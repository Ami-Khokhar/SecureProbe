"""Application configuration - intentionally contains secrets for scanner testing."""

# CWE-798: Hardcoded AWS credentials (synthetic/fake)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# CWE-798: Hardcoded database connection string with password
DATABASE_URL = "postgresql://admin:p4ssw0rd_pr0d@db.example.com:5432/myapp"

# CWE-798: Hardcoded GitLab token (synthetic/fake)
GITLAB_PRIVATE_TOKEN = "glpat-XXXXXXXXXXXXXXXXXXXX"

# CWE-798: Hardcoded JWT signing key
JWT_SECRET = "super-secret-jwt-signing-key-2024-never-share"

# CWE-798: Generic API key
THIRD_PARTY_API_KEY = "api_key_1234567890abcdef1234567890abcdef"

DEBUG = True
ALLOWED_HOSTS = ["*"]
