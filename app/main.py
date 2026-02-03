from fastapi import FastAPI, Request, HTTPException, Depends, Header
from fastapi.responses import JSONResponse, Response
from fastapi.security import APIKeyHeader
import logging
import os
import secrets
import time
import json
from datetime import datetime
from pythonjsonlogger.json import JsonFormatter
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

from waf import rules
from waf import anomaly
from waf import ml_engine
from waf.ratelimit import RateLimiter, IPBlocklist

# JSON Logging Configuration for ELK Stack
class CustomJsonFormatter(JsonFormatter):
    def add_fields(self, log_record, record, message_dict):
        super(CustomJsonFormatter, self).add_fields(log_record, record, message_dict)
        log_record['@timestamp'] = datetime.utcnow().isoformat() + 'Z'
        log_record['service'] = 'beewaf'
        log_record['level'] = record.levelname
        log_record['logger_name'] = record.name

def setup_logging():
    logger = logging.getLogger("beewaf")
    logger.setLevel(logging.INFO)
    logger.propagate = False  # Prevent duplicate logs to root logger
    
    # Clear existing handlers to prevent duplicates on reload
    if logger.handlers:
        logger.handlers.clear()
    
    # Console handler with JSON format (for Docker logs -> Logstash)
    console_handler = logging.StreamHandler()
    formatter = CustomJsonFormatter(
        '%(message)s'
    )
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    
    return logger

log = setup_logging()

# Prometheus Metrics
REQUESTS_TOTAL = Counter(
    'beewaf_requests_total',
    'Total number of requests',
    ['method', 'endpoint', 'status']
)
BLOCKED_TOTAL = Counter(
    'beewaf_blocked_total',
    'Total number of blocked requests',
    ['reason']
)
REQUEST_LATENCY = Histogram(
    'beewaf_request_latency_seconds',
    'Request latency in seconds',
    ['method', 'endpoint']
)
ACTIVE_REQUESTS = Gauge(
    'beewaf_active_requests',
    'Number of active requests'
)
RULES_COUNT = Gauge(
    'beewaf_rules_count',
    'Number of WAF rules loaded'
)
MODEL_LOADED = Gauge(
    'beewaf_model_loaded',
    'Whether the anomaly detection model is loaded (1=yes, 0=no)'
)

app = FastAPI()

# Rate limiter disabled for better attack detection (set very high)
# DISABLED FOR TESTING - voir vraies détections regex/ML
rate_limiter = RateLimiter(max_requests=999999, window_seconds=60)
# DISABLED FOR TESTING - voir vraies détections regex/ML
ip_blocklist = IPBlocklist(block_threshold=999999, block_duration=3600)
MODEL_PATH = os.environ.get('BEEWAF_MODEL_PATH','models/model.pkl')
ML_ENGINE_PATH = os.environ.get('BEEWAF_ML_ENGINE_PATH', 'models/ml_engine.pkl')
TRAIN_DATA = os.environ.get('BEEWAF_TRAIN_DATA','data/train_demo.csv')
CSIC_DATA = os.environ.get('BEEWAF_CSIC_DATA', 'data/csic_database.csv')

# ML Detection Mode: 'legacy' (IsolationForest only) or 'advanced' (3 models ensemble)
ML_MODE = os.environ.get('BEEWAF_ML_MODE', 'advanced')

# API Key Authentication
API_KEY = os.environ.get('BEEWAF_API_KEY', 'changeme-default-key-not-secure')
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

async def verify_api_key(api_key: str = Depends(api_key_header)):
    if api_key is None:
        raise HTTPException(status_code=401, detail="Missing API Key")
    if not secrets.compare_digest(api_key, API_KEY):
        raise HTTPException(status_code=403, detail="Invalid API Key")
    return api_key

@app.on_event("startup")
def startup_event():
    log.info('Startup: initializing ML models')
    
    # Load advanced ML engine (3 models)
    if ML_MODE == 'advanced':
        loaded = ml_engine.load_engine(ML_ENGINE_PATH)
        if loaded:
            log.info('Loaded advanced ML engine (3 models) from %s', ML_ENGINE_PATH)
        else:
            log.info('Advanced ML engine not found at %s', ML_ENGINE_PATH)
            # Try to train if CSIC data exists
            if os.path.exists(CSIC_DATA):
                log.info('Training advanced ML engine from CSIC data...')
                result = ml_engine.train_from_csic(CSIC_DATA, ML_ENGINE_PATH)
                if result.get('ok'):
                    log.info('Advanced ML training complete: F1=%.4f', 
                            result['models']['ensemble']['f1'])
                else:
                    log.warning('Advanced ML training failed: %s', result)
            else:
                log.warning('CSIC data not found at %s, advanced ML disabled', CSIC_DATA)
    
    # Load legacy model (backwards compatibility)
    loaded = anomaly.load_model(MODEL_PATH)
    if not loaded:
        log.info('No legacy model found, training from %s', TRAIN_DATA)
        res = anomaly.train_from_file(TRAIN_DATA, save_path=MODEL_PATH)
        log.info('Legacy training result: %s', res)
    else:
        log.info('Loaded legacy model from %s', MODEL_PATH)
    
    # Update Prometheus metrics
    RULES_COUNT.set(len(rules.list_rules()))
    MODEL_LOADED.set(1 if os.path.exists(MODEL_PATH) else 0)

@app.middleware("http")
async def waf_middleware(request: Request, call_next):
    start_time = time.time()
    ACTIVE_REQUESTS.inc()
    
    # Get real client IP (check X-Original-IP, X-Real-IP or X-Forwarded-For header first for proxy/load balancer)
    x_original_ip = request.headers.get('X-Original-IP')
    x_real_ip = request.headers.get('X-Real-IP')
    x_forwarded_for = request.headers.get('X-Forwarded-For')
    if x_original_ip:
        client = x_original_ip
    elif x_real_ip:
        client = x_real_ip
    elif x_forwarded_for:
        client = x_forwarded_for.split(',')[0].strip()
    else:
        client = request.client.host if request.client else 'unknown'
    
    # Check IP blocklist first (auto-blocked attackers)
    if ip_blocklist.is_blocked(client):
        log.warning('Blocked IP attempt', extra={
            'event': 'blocked',
            'client_ip': client,
            'method': request.method,
            'path': request.url.path,
            'reason': 'ip-blacklisted',
            'status_code': 403
        })
        BLOCKED_TOTAL.labels(reason='ip-blacklist').inc()
        ACTIVE_REQUESTS.dec()
        return JSONResponse(status_code=403, content={
            "blocked": True,
            "reason": "ip-blacklisted",
            "message": "Your IP has been temporarily blocked due to repeated malicious activity"
        })
    
    path = request.url.path
    method = request.method
    query_string = str(request.url.query) if request.url.query else ''
    
    # ========== PATH NORMALIZATION (fix path manipulation bypasses) ==========
    import urllib.parse
    # Normalize path: remove //, /./, /../ patterns
    original_path = path
    # Decode URL-encoded characters first
    decoded_path = urllib.parse.unquote(path)
    # Remove double slashes
    while '//' in decoded_path:
        decoded_path = decoded_path.replace('//', '/')
    # Remove /./
    while '/./' in decoded_path:
        decoded_path = decoded_path.replace('/./', '/')
    # Remove trailing /.
    if decoded_path.endswith('/.'):
        decoded_path = decoded_path[:-2] + '/'
    # Detect and block path traversal attempts
    if '/../' in decoded_path or decoded_path.endswith('/..'):
        log.warning('Request blocked - path traversal attempt', extra={
            'event': 'blocked',
            'client_ip': client,
            'method': method,
            'path': original_path,
            'reason': 'path-traversal-normalized',
            'status_code': 403
        })
        BLOCKED_TOTAL.labels(reason='path-traversal').inc()
        ACTIVE_REQUESTS.dec()
        return JSONResponse(status_code=403, content={"blocked": True, "reason": "path-traversal-detected"})
    path = decoded_path
    # ========== END PATH NORMALIZATION ==========
    
    # ========== HOST HEADER VALIDATION ==========
    host_header = request.headers.get('host', '')
    allowed_hosts = ['localhost', '127.0.0.1', '0.0.0.0']
    # Add custom allowed hosts from env
    custom_hosts = os.environ.get('BEEWAF_ALLOWED_HOSTS', '').split(',')
    allowed_hosts.extend([h.strip() for h in custom_hosts if h.strip()])
    # Extract host without port
    host_without_port = host_header.split(':')[0].lower() if host_header else ''
    # Validate host header
    if host_header and host_without_port not in allowed_hosts:
        # Check if it looks malicious (contains payload patterns)
        if any(c in host_header for c in ["'", '"', '<', '>', ';', '|', '&', '\n', '\r']):
            log.warning('Request blocked - malicious host header', extra={
                'event': 'blocked',
                'client_ip': client,
                'method': method,
                'path': path,
                'reason': 'host-header-injection',
                'host': host_header[:100],
                'status_code': 403
            })
            BLOCKED_TOTAL.labels(reason='host-header-injection').inc()
            ACTIVE_REQUESTS.dec()
            return JSONResponse(status_code=403, content={"blocked": True, "reason": "invalid-host-header"})
    # ========== END HOST HEADER VALIDATION ==========
    
    # ========== SENSITIVE PATHS BLOCKING ==========
    SENSITIVE_PATHS = [
        '/.git', '/.svn', '/.hg', '/.env', '/.htaccess', '/.htpasswd',
        '/.aws', '/.docker', '/.idea', '/.vscode',
        '/config.php', '/config.yml', '/config.json', '/wp-config.php',
        '/settings.py', '/application.properties', '/database.yml',
        '/backup.sql', '/dump.sql', '/database.sql', '/backup.zip', '/backup.tar.gz',
        '/composer.json', '/package.json', '/requirements.txt', '/Gemfile', '/Pipfile',
        '/server-status', '/server-info', '/phpinfo.php', '/info.php', '/test.php',
        '/.DS_Store', '/Thumbs.db', '/web.config', '/elmah.axd',
        '/actuator', '/actuator/env', '/actuator/health',
        '/__debug__', '/debug', '/trace', '/console',
        '/phpmyadmin', '/adminer.php', '/manager',
        '/proc/self', '/etc/passwd', '/etc/shadow'
    ]
    path_lower = path.lower()
    for sensitive in SENSITIVE_PATHS:
        if path_lower == sensitive or path_lower.startswith(sensitive + '/') or path_lower.startswith(sensitive + '.'):
            log.warning('Request blocked - sensitive path access', extra={
                'event': 'blocked',
                'client_ip': client,
                'method': method,
                'path': path,
                'reason': 'sensitive-path',
                'status_code': 403
            })
            BLOCKED_TOTAL.labels(reason='sensitive-path').inc()
            ACTIVE_REQUESTS.dec()
            return JSONResponse(status_code=403, content={"blocked": True, "reason": "access-denied"})
    # ========== END SENSITIVE PATHS BLOCKING ==========
    
    # ========== RANGE HEADER VALIDATION ==========
    range_header = request.headers.get('range', '')
    if range_header:
        # Block malformed or abusive Range headers
        if not range_header.startswith('bytes='):
            pass  # Invalid but not necessarily malicious
        else:
            # Check for overflow attempts
            try:
                range_spec = range_header.replace('bytes=', '')
                for part in range_spec.split(','):
                    part = part.strip()
                    if '-' in part:
                        start, end = part.split('-', 1)
                        if start and int(start) > 10**9:  # > 1GB
                            raise ValueError('Range overflow')
                        if end and int(end) > 10**9:
                            raise ValueError('Range overflow')
            except (ValueError, AttributeError):
                log.warning('Request blocked - malformed range header', extra={
                    'event': 'blocked',
                    'client_ip': client,
                    'method': method,
                    'path': path,
                    'reason': 'range-header-abuse',
                    'range': range_header[:100],
                    'status_code': 400
                })
                BLOCKED_TOTAL.labels(reason='range-header-abuse').inc()
                ACTIVE_REQUESTS.dec()
                return JSONResponse(status_code=400, content={"blocked": True, "reason": "invalid-range-header"})
    # ========== END RANGE HEADER VALIDATION ==========
    
    # Combine path and query for WAF checking
    full_path = f"{path}?{query_string}" if query_string else path
    
    # Skip ONLY health and metrics endpoints from WAF processing
    # DO NOT skip root path - it must be validated!
    if path in ['/metrics', '/health'] and not query_string:
        ACTIVE_REQUESTS.dec()
        return await call_next(request)
    
    body = await request.body()
    body_text = body.decode('utf-8', errors='ignore') if body else ''
    
    # Store body for later use (avoid double reading)
    async def receive():
        return {"type": "http.request", "body": body}
    
    request._receive = receive

    allowed, remaining = rate_limiter.allow_request(client)
    if not allowed:
        log.warning('Request blocked', extra={
            'event': 'blocked',
            'client_ip': client,
            'method': method,
            'path': path,
            'reason': 'rate-limit',
            'status_code': 429
        })
        BLOCKED_TOTAL.labels(reason='rate-limit').inc()
        REQUESTS_TOTAL.labels(method=method, endpoint=path, status='429').inc()
        REQUEST_LATENCY.labels(method=method, endpoint=path).observe(time.time() - start_time)
        ACTIVE_REQUESTS.dec()
        return JSONResponse(status_code=429, content={"blocked": True, "reason": "rate-limit"})

    # ========== HEADER VALIDATION (fix for header injection bypass) ==========
    # Check ALL suspicious headers for XSS/SQLi/command injection patterns
    suspicious_headers = [
        'user-agent', 'referer', 'cookie', 
        # IP-related headers (CRITICAL - these were bypassing WAF)
        'x-forwarded-for', 'x-real-ip', 'x-client-ip', 'client-ip', 'true-client-ip',
        'cf-connecting-ip', 'fastly-client-ip', 'x-cluster-client-ip', 'x-azure-clientip',
        'x-remote-ip', 'x-remote-addr', 'x-original-ip',
        # Host-related headers (host header injection)
        'x-forwarded-host', 'x-host', 'x-http-host-override', 'forwarded',
        'x-original-url', 'x-rewrite-url', 'x-original-host',
        # Protocol/scheme headers
        'x-forwarded-proto', 'x-forwarded-scheme', 'x-url-scheme',
        # Backend headers
        'x-backend-host', 'x-custom-ip-authorization',
        # Authentication headers
        'authorization', 'x-api-key', 'x-auth-token',
        # Other potentially dangerous headers
        'x-debug', 'x-test', 'x-admin', 'x-user', 'x-session',
        'range', 'if-modified-since', 'accept'
    ]
    for header_name in suspicious_headers:
        header_value = request.headers.get(header_name, '')
        if header_value:
            # Check header value against regex rules
            blocked, reason = rules.check_regex_rules('', header_value, {})
            if blocked:
                log.warning('Request blocked - malicious header', extra={
                    'event': 'blocked',
                    'client_ip': client,
                    'method': method,
                    'path': path,
                    'reason': f'header-{header_name}-{reason}',
                    'header_name': header_name,
                    'header_value': header_value[:100],
                    'status_code': 403
                })
                BLOCKED_TOTAL.labels(reason=f'header-{header_name}').inc()
                REQUESTS_TOTAL.labels(method=method, endpoint=path, status='403').inc()
                REQUEST_LATENCY.labels(method=method, endpoint=path).observe(time.time() - start_time)
                ACTIVE_REQUESTS.dec()
                # Record attack for IP blocklist
                auto_blocked = ip_blocklist.record_attack(client)
                if auto_blocked:
                    log.error(f'IP {client} auto-blocked after repeated attacks', extra={'event': 'auto-block', 'client_ip': client})
                return JSONResponse(status_code=403, content={"blocked": True, "reason": f'malicious-header-{header_name}'})
    # ========== END HEADER VALIDATION ==========

    blocked, reason = rules.check_regex_rules(full_path, body_text, dict(request.headers))
    if blocked:
        log.warning('Request blocked', extra={
            'event': 'blocked',
            'client_ip': client,
            'method': method,
            'path': path,
            'reason': reason,
            'status_code': 403,
            'body_preview': body_text[:200] if body_text else ''
        })
        BLOCKED_TOTAL.labels(reason=reason).inc()
        REQUESTS_TOTAL.labels(method=method, endpoint=path, status='403').inc()
        REQUEST_LATENCY.labels(method=method, endpoint=path).observe(time.time() - start_time)
        ACTIVE_REQUESTS.dec()
        # Record attack for IP blocklist
        auto_blocked = ip_blocklist.record_attack(client)
        if auto_blocked:
            log.error(f'IP {client} auto-blocked after repeated attacks', extra={'event': 'auto-block', 'client_ip': client})
        return JSONResponse(status_code=403, content={"blocked": True, "reason": reason})

    # anomaly detection (Advanced ML or Legacy)
    try:
        ml_result = None
        is_anomaly = False
        
        if ML_MODE == 'advanced' and ml_engine.get_engine().is_trained:
            # Use advanced 3-model ensemble
            ml_result = ml_engine.predict_request(full_path, body_text, dict(request.headers))
            is_anomaly = ml_result.get('is_attack', False)
            attack_reason = f"ml-{ml_result.get('attack_type', 'anomaly')}"
            attack_score = ml_result.get('attack_score', 0)
        else:
            # Fallback to legacy IsolationForest
            is_anomaly = anomaly.is_anomaly_for_request(full_path, body_text, dict(request.headers))
            attack_reason = 'anomaly'
            attack_score = 1.0 if is_anomaly else 0.0
        
        if is_anomaly:
            log.warning('Request blocked', extra={
                'event': 'blocked',
                'client_ip': client,
                'method': method,
                'path': path,
                'reason': attack_reason,
                'attack_score': attack_score,
                'model_scores': ml_result.get('model_scores', {}) if ml_result else {},
                'status_code': 403
            })
            BLOCKED_TOTAL.labels(reason=attack_reason).inc()
            REQUESTS_TOTAL.labels(method=method, endpoint=path, status='403').inc()
            REQUEST_LATENCY.labels(method=method, endpoint=path).observe(time.time() - start_time)
            ACTIVE_REQUESTS.dec()
            # Record attack for IP blocklist
            auto_blocked = ip_blocklist.record_attack(client)
            if auto_blocked:
                log.error(f'IP {client} auto-blocked after repeated attacks', extra={'event': 'auto-block', 'client_ip': client})
            return JSONResponse(status_code=403, content={
                "blocked": True, 
                "reason": attack_reason,
                "attack_score": round(attack_score, 3)
            })
    except Exception:
        log.exception('Anomaly detector error')

    # passthrough
    response = await call_next(request)
    latency = time.time() - start_time
    log.info('Request processed', extra={
        'event': 'request',
        'client_ip': client,
        'method': method,
        'path': path,
        'status_code': response.status_code,
        'latency_ms': round(latency * 1000, 2)
    })
    REQUESTS_TOTAL.labels(method=method, endpoint=path, status=str(response.status_code)).inc()
    REQUEST_LATENCY.labels(method=method, endpoint=path).observe(latency)
    ACTIVE_REQUESTS.dec()
    return response

@app.get('/health')
def health():
    ok = os.path.exists(MODEL_PATH)
    ml_engine_status = ml_engine.get_engine().is_trained
    return {
        "status": "ok", 
        "anomaly_detector_trained": ok, 
        "ml_engine_trained": ml_engine_status,
        "ml_mode": ML_MODE,
        "rules_count": len(rules.list_rules())
    }

@app.get('/metrics')
def metrics():
    """Prometheus metrics endpoint"""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.get('/admin/ml-stats', dependencies=[Depends(verify_api_key)])
def ml_stats():
    """Get ML engine statistics and performance metrics."""
    engine = ml_engine.get_engine()
    return {
        "ml_mode": ML_MODE,
        "is_trained": engine.is_trained,
        "training_stats": engine.training_stats,
        "weights": engine.weights,
        "attack_threshold": engine.attack_threshold
    }

@app.post('/admin/ml-predict', dependencies=[Depends(verify_api_key)])
async def ml_predict(request: Request):
    """Test ML prediction on a request body."""
    body = await request.body()
    body_text = body.decode('utf-8', errors='ignore') if body else ''
    
    result = ml_engine.predict_request(
        str(request.url),
        body_text,
        dict(request.headers)
    )
    return result


@app.get('/admin/rules', dependencies=[Depends(verify_api_key)])
def admin_rules():
    return {"rules": rules.list_rules()}

@app.post('/admin/retrain', dependencies=[Depends(verify_api_key)])
def retrain():
    """Retrain legacy anomaly model."""
    res = anomaly.train_from_file(TRAIN_DATA, save_path=MODEL_PATH)
    if not res.get('ok'):
        raise HTTPException(status_code=500, detail=res)
    return res

@app.post('/admin/retrain-ml', dependencies=[Depends(verify_api_key)])
def retrain_ml():
    """Retrain advanced ML engine from CSIC data."""
    if not os.path.exists(CSIC_DATA):
        raise HTTPException(status_code=404, detail=f"CSIC data not found: {CSIC_DATA}")
    
    result = ml_engine.train_from_csic(CSIC_DATA, ML_ENGINE_PATH)
    if not result.get('ok'):
        raise HTTPException(status_code=500, detail=result)
    return result

@app.get('/')
def index():
    return {"service": "BeeWAF", "status":"running"}

@app.post('/echo')
async def echo(request: Request):
    body = await request.body()
    return JSONResponse(content=(body.decode('utf-8', errors='ignore') if body else ''))
