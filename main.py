from flask import Flask, render_template, request, redirect, url_for, session, flash
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import uuid
from datetime import datetime, timedelta
from models import db, User, Message, Token, AuditLog

app = Flask(__name__)
# Configuración
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///seguridad.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.secret_key = 'llave_maestra_tarea_token'

db.init_app(app)

# Generación de llaves RSA del proyecto
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

@app.route('/')
def home():
    if 'user_id' in session: return redirect(url_for('index'))
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    user = User.query.filter_by(username=username).first()
    if not user:
        user = User(username=username, password=password)
        db.session.add(user)
        db.session.commit()
    session['user_id'] = user.id
    return redirect(url_for('index'))

@app.route('/index')
def index():
    if 'user_id' not in session: return redirect(url_for('home'))
    return render_template('index.html')

@app.route('/encrypt', methods=['POST'])
def encrypt():
    texto = request.form['texto']
    label = request.form['label']
    
    # Cifrado RSA
    cifrado = public_key.encrypt(
        texto.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    
    t_string = str(uuid.uuid4())[:20]
    nuevo_msg = Message(user_id=session['user_id'], label=label, encrypted_content=cifrado)
    db.session.add(nuevo_msg)
    db.session.flush()
    
    nuevo_token = Token(message_id=nuevo_msg.id, token_string=t_string, expires_at=datetime.now() + timedelta(days=7))
    db.session.add(nuevo_token)
    
    db.session.add(AuditLog(message_id=nuevo_msg.id, action="Creado", info=f"IP: {request.remote_addr}"))
    db.session.commit()
    
    flash(f"Token: {t_string}")
    return redirect(url_for('historial'))

@app.route('/ver/<t_str>')
def ver(t_str):
    t = Token.query.filter_by(token_string=t_str).first()
    ahora = datetime.now()
    
    if not t or t.is_used or t.message.status == 'Eliminado' or ahora > t.expires_at:
        db.session.add(AuditLog(action="Intento Fallido", info=f"Token Inválido: {t_str} IP: {request.remote_addr}"))
        db.session.commit()
        return "<h3>ERROR: Token inválido, ya usado o expirado.</h3><p>Por seguridad no se puede mostrar el contenido.</p>", 403

    descifrado = private_key.decrypt(
        t.message.encrypted_content,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    ).decode()

    t.is_used = True # Regla de un solo uso
    db.session.add(AuditLog(message_id=t.message.id, action="Leído", info=f"IP: {request.remote_addr}"))
    db.session.commit()
    return render_template('ver.html', texto=descifrado, msg=t.message)

@app.route('/historial')
def historial():
    if 'user_id' not in session: return redirect(url_for('home'))
    msgs = Message.query.filter_by(user_id=session['user_id']).order_by(Message.created_at.desc()).all()
    return render_template('historial.html', msgs=msgs)

@app.route('/eliminar/<id>')
def eliminar(id):
    m = Message.query.get(id)
    if m and m.user_id == session.get('user_id'):
        m.status = 'Eliminado'
        db.session.add(AuditLog(message_id=id, action="Inactivado", info=f"Dueño IP: {request.remote_addr}"))
        db.session.commit()
    return redirect(url_for('historial'))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)

