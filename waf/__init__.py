# BeeWAF - Web Application Firewall Module
# This package provides WAF functionality including:
# - rules: Regex-based attack pattern detection
# - anomaly: Legacy ML-based anomaly detection (IsolationForest)
# - ml_engine: Advanced ML engine with 3 models (Cloudflare-inspired)
# - ratelimit: Rate limiting for brute force protection
# - clamav_scanner: ClamAV integration for malware scanning

from . import rules
from . import anomaly
from . import ratelimit
from . import clamav_scanner
from . import ml_engine

__all__ = ['rules', 'anomaly', 'ratelimit', 'clamav_scanner', 'ml_engine']
__version__ = '2.0.0'
