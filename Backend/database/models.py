from sqlalchemy import Column, Integer, String, Boolean, Float
from .connection import Base

class Log(Base):
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(Float)             # Store timestamp as float for calculations
    source_ip = Column(String)
    event_type = Column(String)
    message = Column(String)
    processed = Column(Boolean, default=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String)           # Always store alert type as string
    source_ip = Column(String)
    message = Column(String)
    severity = Column(String)
    timestamp = Column(Float)             # Optional: store alert creation time as float

class FirewallRule(Base):
    __tablename__ = "firewall_rules"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String, index=True)
    action = Column(String)  # Will be "block" or "unban"
    status = Column(String, default="pending")  # Will change to "applied" once the daemon reads it
    timestamp = Column(Float)
