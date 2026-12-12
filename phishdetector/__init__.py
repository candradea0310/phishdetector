from .email_analyzer import analyze_email
from .scoring import Report
from .url_analyzer import analyze_url

__version__ = "1.0.0"
__all__ = ["analyze_url", "analyze_email", "Report", "__version__"]
