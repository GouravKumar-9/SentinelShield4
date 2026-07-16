import sys
import os
import pyotp

# Add the project root to the sys path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database.database import SessionLocal
from app.database.models import User

def setup_admin_mfa():
    db = SessionLocal()
    admin = db.query(User).filter(User.username == "admin").first()
    if not admin:
        print("Admin user not found.")
        return

    if admin.mfa_enabled:
        print(f"MFA is already enabled for admin. Secret: {admin.mfa_secret}")
    else:
        secret = pyotp.random_base32()
        admin.mfa_secret = secret
        admin.mfa_enabled = True
        db.commit()
        print(f"MFA enabled for admin!")
        print(f"Secret: {secret}")
        uri = pyotp.totp.TOTP(secret).provisioning_uri(name="admin", issuer_name="SentinelShield3")
        print(f"Provisioning URI: {uri}")
        print("Add this to your Authenticator app!")

if __name__ == "__main__":
    setup_admin_mfa()
