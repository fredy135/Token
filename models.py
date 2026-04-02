from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    label = db.Column(db.String(100))
    encrypted_content = db.Column(db.LargeBinary)
    status = db.Column(db.String(20), default='Activo')
    created_at = db.Column(db.DateTime, default=datetime.now)
    token = db.relationship('Token', backref='message', uselist=False)
    logs = db.relationship('AuditLog', backref='message_ref', lazy=True)

class Token(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    message_id = db.Column(db.Integer, db.ForeignKey('message.id'), nullable=False)
    token_string = db.Column(db.String(100), unique=True)
    is_used = db.Column(db.Boolean, default=False)
    expires_at = db.Column(db.DateTime)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    message_id = db.Column(db.Integer, db.ForeignKey('message.id'), nullable=True)
    action = db.Column(db.String(50))
    info = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime, default=datetime.now)

    