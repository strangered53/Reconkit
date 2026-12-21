TIMEOUT_SECONDS = 5
TOOL_VERSION = "0.3.0"
USER_AGENT = f"ReconKit/{TOOL_VERSION} (authorized security inventory)"
MAX_PAGE_BYTES = 128 * 1024
MAX_SCOPED_PORTS = 32
MAX_SITE_LINKS = 100
MAX_SITE_FORMS = 50
MAX_PATH_WORDS = 1000
MAX_PATH_PROBES = 2000
PATH_TIMEOUT_SECONDS = 3
PATH_REQUEST_DELAY = 0.1
PATH_BODY_LIMIT = 512
MAX_DEEP_REQUESTS = 30
MAX_DEEP_ASSETS = 20
MAX_DEEP_SOURCE_MAPS = 5
DEEP_BODY_LIMIT = 256 * 1024
DEFAULT_PATHS = (
    "robots.txt", "sitemap.xml", "security.txt", ".well-known/", "admin/", "login/",
    "dashboard/", "api/", "graphql", "docs/", "swagger/", "uploads/", "assets/", "static/",
    "backup/", "backups/", "dev/", "test/", "staging/", "status", "health", "debug/",
    "flag", "flag.txt", "flag.php", "flags/", "challenge/", "secret/", "hidden/",
    ".git/", ".git/HEAD", ".git/config", ".env", ".env.local", "config/", "server-info",
    "phpinfo.php", "config.php.bak", "backup.zip", "site.zip", "dump.sql", "database.sql",
    "wp-admin/", "wp-login.php", "administrator/", "robots.txt.bak",
)
PORT_CONNECT_TIMEOUT = 0.5
