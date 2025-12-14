from fastapi import FastAPI, HTTPException, Depends
from sqlalchemy.orm import Session
from models import SessionLocal, ThreatIntelligence, init_db
from pydantic import BaseModel
from typing import Optional
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# Enable CORS allowing all for local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic model for response
class SecurityReport(BaseModel):
    risk: bool
    risk_type: Optional[str] = None
    message: str

# Dependency to get DB session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.on_event("startup")
def on_startup():
    # Ensure tables exist
    init_db()

# Corrected Endpoint Path: /api/check-url
@app.get("/api/check-url", response_model=SecurityReport)
def check_url(url: str, db: Session = Depends(get_db)):
    print(f"Checking URL: {url}") # Debug log
    
    # helper to check a specific variation
    def check_db(u):
        return db.query(ThreatIntelligence).filter(ThreatIntelligence.url == u).first()

    # 1. Exact match
    threat = check_db(url)
    
    # 2. Try removing protocol (http:// or https://)
    if not threat:
        clean_url = url.replace("https://", "").replace("http://", "")
        threat = check_db(clean_url)
    
    # 3. Try removing protocol AND trailing slash
    if not threat:
        clean_url = url.replace("https://", "").replace("http://", "").rstrip("/")
        threat = check_db(clean_url)

    if threat:
        print(f" -> FOUND: {threat.risk_type}")
        return SecurityReport(
            risk=threat.risk_level,
            risk_type=threat.risk_type,
            message=threat.message or "Access to this site is restricted."
        )
    
    print(" -> SAFE (Not found in DB)")
    # If not found in DB, assume safe
    return SecurityReport(
        risk=False,
        risk_type=None,
        message="Site is clean."
    )

if __name__ == "__main__":
    import uvicorn
    # Use PORT from env if available, else 8000
    import os
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=".env.local")
    port = int(os.getenv("PORT", 8000))
    
    uvicorn.run(app, host="127.0.0.1", port=port)
