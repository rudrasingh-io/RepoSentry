import os

STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL", "")
JWT_SECRET = os.getenv("JWT_SECRET", "")
DEBUG = False
