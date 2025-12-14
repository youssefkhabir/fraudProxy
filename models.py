from sqlalchemy import create_engine, Column, Integer, String, Boolean, Text, TIMESTAMP
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
import os
from dotenv import load_dotenv

# Load environment variables from .env.local
load_dotenv(dotenv_path=".env.local")

# Define the Base
Base = declarative_base()

class ThreatIntelligence(Base):
    __tablename__ = 'threat_intelligence'

    id = Column(Integer, primary_key=True, autoincrement=True)
    url = Column(Text, unique=True, nullable=False)
    risk_level = Column(Boolean, nullable=False)  # True = Risk, False = Safe
    risk_type = Column(String(50), nullable=True) # e.g., "Phishing"
    message = Column(Text, nullable=True)
    created_at = Column(TIMESTAMP, default=datetime.utcnow)

# Database Connection
# Construct connection string from env vars
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASSWORD = os.getenv("DB_PASSWORD", "password")
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = os.getenv("DB_PORT", "5432")
DB_NAME = os.getenv("DB_NAME", "postgres")

DATABASE_URL = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    Base.metadata.create_all(bind=engine)
