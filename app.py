# Desarrollado por Andrés Enrique Hansen
# PREFECTURA NAVAL ARGENTINA - DIRECCION DE INFORMÁTICA Y COMUNICACIONES – DIVISION SISTEMAS DE INFORMACION GEOGRAFICA
# app.py - Versión 2 (Orientado a Eventos)

import os
import csv
import io
import uuid
import zipfile
import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, send_from_directory, flash, session, abort, send_file
from flask_sqlalchemy import SQLAlchemy
from functools import wraps
from PIL import Image, ImageDraw, ImageFont
from sqlalchemy import or_, func
from datetime import datetime
from sqlalchemy.types import Date, DateTime
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_bcrypt import Bcrypt
import qrcode

# --- 1. CONFIGURACIÓN INICIAL ---
app = Flask(__name__)
# Se añade una clave secreta, necesaria para mostrar mensajes flash.
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'una-clave-secreta-muy-dificil-para-local')
# Lógica para la base de datos (Producción vs. Local)
DATABASE_URL = os.environ.get('DATABASE_URL')

if DATABASE_URL and DATABASE_URL.startswith('postgresql://'):
    # Estamos en producción (Render), usamos PostgreSQL
    app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URL
else:
    # Estamos en local, usamos SQLite
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///invitaciones.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login' # Indica a Flask-Login cuál es la ruta de la página de login
login_manager.login_message_category = 'info'
login_manager.login_message = "Por favor, inicie sesión para acceder a esta página."

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Decorador para restringir el acceso basado en roles
def roles_required(*roles):
    def wrapper(fn):
        @wraps(fn)
        def decorated_view(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role not in roles:
                flash("No tienes permiso para acceder a esta página.", "danger")
                return redirect(url_for('gestionar_eventos'))
            return fn(*args, **kwargs)
        return decorated_view
    return wrapper

# --- 2. MODELOS DE DATOS (MODIFICADO) ---

# Tabla de asociación para la relación muchos a muchos entre User y Evento
user_eventos_association = db.Table('user_eventos',
    db.Column('user_id', db.Integer, db.ForeignKey('user.id'), primary_key=True),
    db.Column('evento_id', db.Integer, db.ForeignKey('evento.id'), primary_key=True)
)

# (NUEVO) Modelo para la tabla de Eventos.
class Evento(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nombre_evento = db.Column(db.String(150), nullable=False)
    fecha = db.Column(Date, nullable=True) # Campo opcional para la fecha del evento
    # Relación: Un evento puede tener muchos invitados.
    # El 'cascade' asegura que si se borra un evento, se borran sus invitados.
    invitados = db.relationship('Invitado', backref='evento', lazy=True, cascade="all, delete-orphan")
    # Relación para saber qué editores están asignados a un evento
    editores_asignados = db.relationship('User', secondary=user_eventos_association, lazy='subquery',
        back_populates='eventos_asignados')

    def __repr__(self):
        return f'<Evento {self.nombre_evento}>'

# (MODIFICADO) Modelo Invitado ahora tiene una relación con Evento.
class Invitado(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    apellidos = db.Column(db.String(100), nullable=False)
    nombres = db.Column(db.String(100), nullable=False)
    titulo = db.Column(db.String(50))
    invita = db.Column(db.String(50))
    cargo_funcion = db.Column(db.String(150))
    fecha_ingreso = db.Column(DateTime, nullable=True)
    metodo_ingreso = db.Column(db.String(20), nullable=True)
    # El campo 'nombre_acto' se elimina de aquí, ahora lo tomaremos del Evento.
    palco = db.Column(db.String(100))
    estacionamiento = db.Column(db.String(50))
    unique_id = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    # (NUEVO) Llave foránea para vincular al invitado con un evento.
    evento_id = db.Column(db.Integer, db.ForeignKey('evento.id'), nullable=False)

    def __repr__(self):
        return f'<Invitado {self.nombres} {self.apellidos}>'

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(60), nullable=False) # Guardará el hash, no la contraseña real
    role = db.Column(db.String(20), nullable=False, default='Consultor') # Roles: Administrador, Editor, Consultor
    # Relación para saber qué eventos tiene asignados un usuario
    eventos_asignados = db.relationship('Evento', secondary=user_eventos_association, lazy='subquery',
        back_populates='editores_asignados')

class ScanLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(DateTime, nullable=False, default=datetime.utcnow)
    status = db.Column(db.String(50), nullable=False) # 'success', 'warning_duplicate', 'error_invalid'
    evento_id = db.Column(db.Integer, db.ForeignKey('evento.id'), nullable=False)

    def __repr__(self):
        return f'<ScanLog {self.id} - {self.status}>'

# --- 3. RUTAS DE LA APLICACIÓN (MODIFICADO) ---

# (MODIFICADO) La ruta raíz ahora redirige a la gestión de eventos.
@app.route('/')
@login_required
def index():
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard')) 
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form.get('username')).first()
        if user and bcrypt.check_password_hash(user.password, request.form.get('password')):
            login_user(user, remember=True)
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('dashboard'))
        else:
            flash('Login incorrecto. Por favor, verifique su usuario y contraseña.', 'danger')
    return render_template('login.html')

@app.route('/admin/users/crear', methods=['GET', 'POST'])
@login_required
@roles_required('Superusuario')
def crear_usuario():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        role = request.form.get('role')

        # Verificar si el usuario ya existe
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('El nombre de usuario ya existe. Por favor, elija otro.', 'danger')
            return redirect(url_for('crear_usuario'))

        if not password:
            flash('La contraseña no puede estar vacía.', 'danger')
            return redirect(url_for('crear_usuario'))

        # Hashear la contraseña y crear el nuevo usuario
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        nuevo_usuario = User(username=username, password=hashed_password, role=role)
        db.session.add(nuevo_usuario)
        db.session.commit()

        flash(f'Usuario "{username}" creado con éxito.', 'success')
        return redirect(url_for('manage_users'))

    return render_template('crear_usuario.html')

@app.route('/admin/users/editar/<int:user_id>', methods=['GET', 'POST'])
@login_required
@roles_required('Superusuario')
def editar_usuario(user_id):
    user_a_editar = User.query.get_or_404(user_id)

    if request.method == 'POST':
        # Actualizar el rol
        user_a_editar.role = request.form.get('role')

        # Actualizar la contraseña SÓLO si se proporcionó una nueva
        form_password = request.form.get('password')
        if form_password:
            hashed_password = bcrypt.generate_password_hash(form_password).decode('utf-8')
            user_a_editar.password = hashed_password
            flash('Rol y contraseña actualizados con éxito.', 'success')
        else:
            flash('Rol actualizado con éxito. La contraseña no se modificó.', 'info')

        db.session.commit()
        return redirect(url_for('manage_users'))

    return render_template('editar_usuario.html', user=user_a_editar)

@app.route('/admin/users/eliminar/<int:user_id>', methods=['POST'])
@login_required
@roles_required('Superusuario')
def eliminar_usuario(user_id):
    # Prevenir que un usuario se elimine a sí mismo
    if user_id == current_user.id:
        flash('No puedes eliminar tu propia cuenta.', 'danger')
        return redirect(url_for('manage_users'))

    user_a_eliminar = User.query.get_or_404(user_id)
    db.session.delete(user_a_eliminar)
    db.session.commit()
    flash(f'Usuario "{user_a_eliminar.username}" eliminado correctamente.', 'warning')
    return redirect(url_for('manage_users'))

@app.route('/admin/users')
@login_required
@roles_required('Superusuario', 'Administrador')
def manage_users():
    users = User.query.all()
    return render_template('admin_users.html', users=users)

@app.route('/admin/user/<int:user_id>', methods=['GET', 'POST'])
@login_required
@roles_required('Superusuario', 'Administrador')
def manage_user_events(user_id):
    user = User.query.get_or_404(user_id)
    if user.role != 'Editor':
        flash('Solo se pueden asignar eventos a usuarios con el rol de Editor.', 'warning')
        return redirect(url_for('manage_users'))

    if request.method == 'POST':
        # Obtenemos los IDs de los eventos seleccionados en el formulario
        eventos_ids = request.form.getlist('eventos')
        # Buscamos los objetos Evento correspondientes
        eventos_asignados = Evento.query.filter(Evento.id.in_(eventos_ids)).all()
        # Asignamos la nueva lista de eventos al usuario
        user.eventos_asignados = eventos_asignados
        db.session.commit()
        flash(f'Eventos para {user.username} actualizados con éxito.', 'success')
        return redirect(url_for('manage_users'))

    eventos_todos = Evento.query.all()
    return render_template('manage_user_events.html', user=user, eventos_todos=eventos_todos)

@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('login'))

# (NUEVO) Ruta para la página de búsqueda manual dedicada.
@app.route('/busqueda_manual', methods=['GET'])
@login_required
def busqueda_manual():
    eventos = Evento.query.order_by(Evento.nombre_evento).all()
    resultados = []

    # Obtenemos todos los parámetros de la URL
    evento_id = request.args.get('evento_id', type=int)
    q = request.args.get('q', '')
    filtro_palco = request.args.get('palco', '')
    filtro_estacionamiento = request.args.get('estacionamiento', '')
    
    # Valores para poblar los dropdowns
    distinct_palcos = []
    distinct_estacionamientos = []

    if evento_id:
        # Empezamos la consulta base para el evento seleccionado
        query_resultados = Invitado.query.filter_by(evento_id=evento_id)
        
        # Aplicamos los filtros
        if q:
            search_term = f"%{q}%"
            query_resultados = query_resultados.filter(or_(Invitado.nombres.ilike(search_term), Invitado.apellidos.ilike(search_term)))
        if filtro_palco:
            query_resultados = query_resultados.filter(Invitado.palco == filtro_palco)
        if filtro_estacionamiento:
            query_resultados = query_resultados.filter(Invitado.estacionamiento == filtro_estacionamiento)
        
        resultados = query_resultados.all()

        # Obtenemos los valores únicos para los filtros del evento seleccionado
        distinct_palcos = [p[0] for p in db.session.query(Invitado.palco).filter(Invitado.evento_id == evento_id, Invitado.palco != '').distinct().order_by(Invitado.palco).all()]
        distinct_estacionamientos = [e[0] for e in db.session.query(Invitado.estacionamiento).filter(Invitado.evento_id == evento_id, Invitado.estacionamiento != '').distinct().order_by(Invitado.estacionamiento).all()]

    return render_template(
        'busqueda_manual.html', 
        eventos=eventos, 
        resultados=resultados, 
        search_query=q,
        selected_evento_id=evento_id,
        current_filters={
            'palco': filtro_palco,
            'estacionamiento': filtro_estacionamiento
        },
        distinct_palcos=distinct_palcos,
        distinct_estacionamientos=distinct_estacionamientos
    )

# Ruta para crear y listar eventos. Esta es la nueva página principal.
@app.route('/eventos', methods=['GET', 'POST'])
@login_required
def gestionar_eventos():
    if request.method == 'POST':
        if current_user.role not in ['Superusuario', 'Administrador', 'Editor']:
            flash("No tienes permiso para crear eventos.", "danger")
            return redirect(url_for('gestionar_eventos'))        
        nombre_evento = request.form['nombre_evento']
        if nombre_evento:
            nuevo_evento = Evento(nombre_evento=nombre_evento)
            db.session.add(nuevo_evento)
            if current_user.role == 'Editor':
                current_user.eventos_asignados.append(nuevo_evento)            
            db.session.commit()
            flash(f"Evento '{nombre_evento}' creado con éxito.", 'success')
        else:
            flash("El nombre del evento no puede estar vacío.", 'danger')
        return redirect(url_for('gestionar_eventos'))

    if current_user.role == 'Editor':
        # Un Editor solo ve sus eventos asignados
        eventos = current_user.eventos_asignados
    else:
        # Un Administrador (o futuro rol) ve todo
        eventos = Evento.query.order_by(Evento.id.desc()).all()
        
    return render_template('eventos.html', eventos=eventos)

# (NUEVO) Ruta para ver los invitados de UN evento específico y agregar nuevos.
@app.route('/evento/<int:evento_id>', methods=['GET', 'POST'])
@login_required
def detalle_evento(evento_id):
    evento = Evento.query.get_or_404(evento_id)
    if current_user.role == 'Editor' and evento not in current_user.eventos_asignados:
        abort(403)
    # Lógica para agregar invitado (POST) no cambia.
    if request.method == 'POST':
        if current_user.role not in ['Superusuario', 'Administrador', 'Editor']:
            flash("No tienes permiso para añadir invitados.", "danger")
            return redirect(url_for('detalle_evento', evento_id=evento.id))        
        nuevo_invitado = Invitado(
            apellidos=request.form['apellidos'],
            nombres=request.form['nombres'],
            titulo=request.form['titulo'],
            invita=request.form['invita'],
            cargo_funcion=request.form['cargo_funcion'],
            palco=request.form['palco'],
            estacionamiento=request.form['estacionamiento'],
            evento_id=evento.id
        )
        db.session.add(nuevo_invitado)
        db.session.commit()
        flash("Invitado agregado correctamente.", "success")
        return redirect(url_for('detalle_evento', evento_id=evento.id))
    
    # --- Lógica de Búsqueda y Filtros para el método GET ---
    
    # 1. Obtener valores de los filtros desde la URL
    q = request.args.get('q', default="", type=str)
    filtro_palco = request.args.get('palco', default="", type=str)
    filtro_estacionamiento = request.args.get('estacionamiento', default="", type=str)
    filtro_estado = request.args.get('estado', default="", type=str)

    # 2. Empezar la consulta base
    invitados_query = Invitado.query.filter_by(evento_id=evento.id)

    # 3. Aplicar filtros dinámicamente
    if q:
        search_term = f"%{q}%"
        invitados_query = invitados_query.filter(or_(Invitado.nombres.ilike(search_term), Invitado.apellidos.ilike(search_term)))
    if filtro_palco:
        invitados_query = invitados_query.filter(Invitado.palco == filtro_palco)
    if filtro_estacionamiento:
        invitados_query = invitados_query.filter(Invitado.estacionamiento == filtro_estacionamiento)
    if filtro_estado == 'ingresaron':
        invitados_query = invitados_query.filter(Invitado.fecha_ingreso.isnot(None))
    elif filtro_estado == 'en_espera':
        invitados_query = invitados_query.filter(Invitado.fecha_ingreso.is_(None))

    # 4. Obtener listas de valores únicos para poblar los dropdowns de filtros
    distinct_palcos = db.session.query(Invitado.palco).filter(Invitado.evento_id == evento.id, Invitado.palco != '').distinct().order_by(Invitado.palco).all()
    distinct_estacionamientos = db.session.query(Invitado.estacionamiento).filter(Invitado.evento_id == evento.id, Invitado.estacionamiento != '').distinct().order_by(Invitado.estacionamiento).all()
    
    # 5. Paginar los resultados finales
    page = request.args.get('page', 1, type=int)
    invitados_paginados = invitados_query.order_by(Invitado.apellidos).paginate(
        page=page, per_page=25, error_out=False
    )

    # 6. Pasar todos los datos a la plantilla
    return render_template(
        'listado.html', 
        evento=evento, 
        invitados=invitados_paginados,
        # Pasamos los valores actuales de los filtros para que el form los recuerde
        search_query=q,
        current_filters={
            'palco': filtro_palco,
            'estacionamiento': filtro_estacionamiento,
            'estado': filtro_estado
        },
        # Pasamos las listas de opciones para los dropdowns
        distinct_palcos=[p[0] for p in distinct_palcos],
        distinct_estacionamientos=[e[0] for e in distinct_estacionamientos]
    )   

@app.route('/escaner')
@login_required
def escaner_qr():
    return render_template('escaner.html')

@app.route('/escaner/verificar', methods=['POST'])
@login_required
def verificar_qr_con_escaner():
    qr_url = request.json.get('qr_url')
    if not qr_url:
        return {'status': 'error', 'message': 'No se recibió QR.'}

    try:
        unique_id = qr_url.split('/')[-1]
        invitado = Invitado.query.filter_by(unique_id=unique_id).first()

        if not invitado:
            # Aunque no se encuentre el invitado, intentamos loguear el evento si es posible
            # Esta parte es opcional y más compleja. Por ahora, no logueamos eventos inválidos.
            return {'status': 'error', 'message': 'INVITACIÓN INVÁLIDA'}
        
        # Si encontramos al invitado, podemos loguear el evento
        evento_id_log = invitado.evento_id

        if invitado.fecha_ingreso:
            log = ScanLog(status='warning_duplicate', evento_id=evento_id_log)
            db.session.add(log)
            db.session.commit()
            return {
                'status': 'warning',
                'message': 'INGRESO YA REGISTRADO',
                'nombre': f'{invitado.nombres} {invitado.apellidos}',
                'fecha': invitado.fecha_ingreso.strftime('%d/%m/%Y %H:%M:%S')
            }
        
        invitado.fecha_ingreso = datetime.utcnow()
        invitado.metodo_ingreso = 'QR' # <-- Asignamos el método
        log = ScanLog(status='success', evento_id=evento_id_log)
        db.session.add(log)
        db.session.commit()
        
        return {
            'status': 'success',
            'message': 'INGRESO VÁLIDO Y REGISTRADO',
            'nombre': f'{invitado.nombres} {invitado.apellidos}',
            'cargo': invitado.cargo_funcion or 'No especificado'
        }

    except Exception as e:
        db.session.rollback()
        return {'status': 'error', 'message': f'Error en el servidor: {str(e)}'}

@app.route('/registrar_asistencia/<int:invitado_id>', methods=['POST'])
@login_required
def registrar_asistencia(invitado_id):
    invitado = Invitado.query.get_or_404(invitado_id)
    
    if invitado.fecha_ingreso is None:
        invitado.fecha_ingreso = datetime.utcnow()
        invitado.metodo_ingreso = 'Manual' # <-- Asignamos el método
        db.session.commit()
        flash(f"ACCESO REGISTRADO para {invitado.nombres} {invitado.apellidos}.", "success")
    else:
        flash(f"ATENCIÓN: Este invitado ya había sido registrado el {invitado.fecha_ingreso.strftime('%d/%m/%Y a las %H:%M:%S')}.", "warning")
        
    return redirect(url_for('busqueda_manual'))   
    

# (MODIFICADO) Ahora obtiene el nombre del acto desde el evento asociado.

def _crear_imagen_invitacion(invitado):
    """Función auxiliar que genera la imagen de una invitación y la devuelve como un objeto PIL.Image."""
    W, H = (800, 950)
    color_fondo = "#FEF9E7"
    color_azul = "#1A5276"
    
    plantilla = Image.new('RGB', (W, H), color_fondo)
    dibujo = ImageDraw.Draw(plantilla)

    # ... (El código de dibujo es exactamente el mismo que en 'generar_invitacion')
    dibujo.rectangle([0, 200, W, 270], fill=color_azul)
    borde_ancho = 10
    recuadro_x0, recuadro_y0 = 215, 340
    recuadro_x1, recuadro_y1 = 585, 710
    dibujo.rectangle([recuadro_x0, recuadro_y0, recuadro_x1, recuadro_y1], outline=color_azul, width=borde_ancho)

    try:
        font_acto = ImageFont.truetype("arial.ttf", 35)
        font_pna = ImageFont.truetype("arialbd.ttf", 40)
        font_sector = ImageFont.truetype("arialbd.ttf", 45)
        font_palco = ImageFont.truetype("arial.ttf", 35)
        font_nombre = ImageFont.truetype("arial.ttf", 30)
        font_titulo = ImageFont.truetype("arial.ttf", 25)  # <-- NUEVA FUENTE
        font_leyenda = ImageFont.truetype("arial.ttf", 25)
        font_estac = ImageFont.truetype("arial.ttf", 25)
    except IOError:
        font_acto = font_pna = font_sector = font_palco = font_nombre = font_titulo = font_leyenda = font_estac = ImageFont.load_default()

    acto_text = invitado.evento.nombre_evento.upper() if invitado.evento.nombre_evento else ""
    w_acto = dibujo.textlength(acto_text, font=font_acto)
    dibujo.text(((W - w_acto) / 2, 80), acto_text, font=font_acto, fill="black")
    
    pna_text = "PREFECTURA NAVAL ARGENTINA"
    w_pna = dibujo.textlength(pna_text, font=font_pna)
    dibujo.text(((W - w_pna) / 2, 125), pna_text, font=font_pna, fill="black")

    sector_text = "SECTOR"
    w_sector = dibujo.textlength(sector_text, font=font_sector)
    dibujo.text(((W - w_sector) / 2, 215), sector_text, font=font_sector, fill="white")

    palco_text = invitado.palco.upper() if invitado.palco else ""
    w_palco = dibujo.textlength(palco_text, font=font_palco)
    dibujo.text(((W-w_palco)/2, 280), palco_text, font=font_palco, fill="black")

    # 1. Preparamos los textos por separado
    nombre_invitado = f"{invitado.apellidos.upper()} {invitado.nombres.upper()}"
    titulo_invitado = invitado.titulo.upper() if invitado.titulo else ""

    # 2. Dibujamos el nombre (Y=725)
    w_nombre = dibujo.textlength(nombre_invitado, font=font_nombre)
    dibujo.text(((W - w_nombre) / 2, 725), nombre_invitado, font=font_nombre, fill="black")

    # 3. Dibujamos el título debajo del nombre (Y=760)
    if titulo_invitado:
        w_titulo = dibujo.textlength(titulo_invitado, font=font_titulo)
        dibujo.text(((W - w_titulo) / 2, 760), titulo_invitado, font=font_titulo, fill="black")
    
    # 4. Dibujamos la leyenda, ahora más abajo para evitar superposición (Y=800)
    leyenda_text = "Es necesaria la presentación para su correcta ubicación."
    w_leyenda = dibujo.textlength(leyenda_text, font=font_leyenda)
    dibujo.text(((W-w_leyenda)/2, 800), leyenda_text, font=font_leyenda, fill="#333")

    # 5. Restauramos el texto del estacionamiento
    estac_text = f"Estacionamiento: {invitado.estacionamiento.upper()}" if invitado.estacionamiento else ""
    dibujo.text((50, 880), estac_text, font=font_estac, fill="black")

    url_verificacion = url_for('verificar_invitado', unique_id=invitado.unique_id, _external=True)
    qr = qrcode.QRCode(version=1, box_size=10, border=2)
    qr.add_data(url_verificacion)
    qr.make(fit=True)
    img_qr = qr.make_image(fill_color=color_azul, back_color="white")
    
    qr_size = 350
    img_qr = img_qr.resize((qr_size, qr_size))
    qr_x = int((W - qr_size) / 2)
    qr_y = 350
    plantilla.paste(img_qr, (qr_x, qr_y))

    return plantilla

@app.route('/generar_invitacion/<int:invitado_id>')
@login_required
def generar_invitacion(invitado_id):
    invitado = Invitado.query.get_or_404(invitado_id)
    
    # Usamos la nueva función auxiliar para crear la imagen
    plantilla = _crear_imagen_invitacion(invitado)
    
    # El resto de la lógica para guardar y enviar el archivo no cambia
    ruta_guardado = os.path.join('static', 'qr_generados')
    if not os.path.exists(ruta_guardado):
        os.makedirs(ruta_guardado)
        
    nombre_archivo_guardado = f'invitacion_{invitado.id}.png'
    plantilla.save(os.path.join(ruta_guardado, nombre_archivo_guardado))
    
    nombre_archivo_descarga = f"{invitado.apellidos.upper()}_{invitado.nombres.upper().replace(' ', '_')}.png"

    return send_from_directory(
        directory=ruta_guardado, 
        path=nombre_archivo_guardado, 
        download_name=nombre_archivo_descarga, 
        as_attachment=True
    )


@app.route('/evento/<int:evento_id>/descargar_zip')
@login_required
@roles_required('Administrador', 'Editor')
def descargar_invitaciones_zip(evento_id):
    evento = Evento.query.get_or_404(evento_id)
    if current_user.role == 'Editor' and evento not in current_user.eventos_asignados:
        abort(403)
        
    # Usamos un buffer en memoria para no escribir en disco
    memory_file = io.BytesIO()

    with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
        for invitado in evento.invitados:
            # Generar la imagen para cada invitado
            imagen_invitacion = _crear_imagen_invitacion(invitado)
            
            # Crear un buffer en memoria para la imagen PNG
            img_buffer = io.BytesIO()
            imagen_invitacion.save(img_buffer, format='PNG')
            img_buffer.seek(0) # Rebobinar el buffer de la imagen
            
            # Definir el nombre del archivo dentro del ZIP
            nombre_archivo = f"{invitado.apellidos.upper()}_{invitado.nombres.upper().replace(' ', '_')}.png"
            
            # Escribir la imagen al archivo ZIP
            zf.writestr(nombre_archivo, img_buffer.read())

    memory_file.seek(0) # Rebobinar el buffer del ZIP
    
    nombre_zip = f"invitaciones_{evento.nombre_evento.replace(' ', '_')}.zip"

    return send_file(
        memory_file,
        download_name=nombre_zip,
        as_attachment=True,
        mimetype='application/zip'
    )

@app.route('/evento/<int:evento_id>/exportar_excel')
@login_required
@roles_required('Superusuario', 'Administrador', 'Editor', 'Consultor')
def exportar_asistencia_excel(evento_id):
    evento = Evento.query.get_or_404(evento_id)
    if current_user.role == 'Editor' and evento not in current_user.eventos_asignados:
        abort(403)

    # Preparamos los datos en una lista de diccionarios
    datos_para_excel = []
    for invitado in evento.invitados:
        datos_para_excel.append({
            'Apellido': invitado.apellidos,
            'Nombre': invitado.nombres,
            'Estado de Ingreso': 'Ingresó' if invitado.fecha_ingreso else 'En espera',
            'Método de Ingreso': invitado.metodo_ingreso if invitado.metodo_ingreso else '',
            'Fecha y Hora de Ingreso': invitado.fecha_ingreso.strftime('%d/%m/%Y %H:%M:%S') if invitado.fecha_ingreso else ''
        })

    # Creamos el DataFrame y el archivo Excel en memoria
    df = pd.DataFrame(datos_para_excel)
    output = io.BytesIO()

    with pd.ExcelWriter(output, engine='openpyxl') as writer:
        df.to_excel(writer, index=False, sheet_name='Asistencia')

    output.seek(0)

    nombre_archivo = f"reporte_asistencia_{evento.nombre_evento.replace(' ', '_')}.xlsx"

    return send_file(
        output,
        download_name=nombre_archivo,
        as_attachment=True,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )

# Ruta de verificación (sin cambios).
@app.route('/verificar/<unique_id>')
@login_required
def verificar_invitado(unique_id):
    invitado = Invitado.query.filter_by(unique_id=unique_id).first()
    return render_template('verificar.html', invitado=invitado)

# (NUEVO) Ruta para eliminar un invitado.
@app.route('/delete_invitado/<int:invitado_id>', methods=['POST'])
@login_required
@roles_required('Administrador', 'Editor')
def delete_invitado(invitado_id):
    # Buscamos al invitado por su ID, si no lo encuentra da error 404.
    invitado_a_eliminar = Invitado.query.get_or_404(invitado_id)
    if current_user.role == 'Editor' and invitado_a_eliminar.evento not in current_user.eventos_asignados:
        abort(403)    
    # Guardamos el ID del evento para saber a dónde redirigir después.
    evento_id_redirect = invitado_a_eliminar.evento.id
    
    try:
        db.session.delete(invitado_a_eliminar)
        db.session.commit()
        flash('Invitado eliminado correctamente.', 'warning')
    except:
        db.session.rollback()
        flash('Error al eliminar el invitado.', 'danger')

    return redirect(url_for('detalle_evento', evento_id=evento_id_redirect))


# (NUEVO) Ruta para editar los datos de un invitado.
@app.route('/edit_invitado/<int:invitado_id>', methods=['GET', 'POST'])
@login_required
@roles_required('Administrador', 'Editor')
def edit_invitado(invitado_id):
    invitado_a_editar = Invitado.query.get_or_404(invitado_id)
    if current_user.role == 'Editor' and invitado_a_editar.evento not in current_user.eventos_asignados:
        abort(403)
    # Si el formulario se envía (método POST)
    if request.method == 'POST':
        # Actualizamos los datos del objeto invitado con los del formulario
        invitado_a_editar.apellidos = request.form['apellidos']
        invitado_a_editar.nombres = request.form['nombres']
        invitado_a_editar.titulo = request.form['titulo']
        invitado_a_editar.invita = request.form['invita']
        invitado_a_editar.cargo_funcion = request.form['cargo_funcion']
        invitado_a_editar.palco = request.form['palco']
        invitado_a_editar.estacionamiento = request.form['estacionamiento']
        
        try:
            db.session.commit()
            flash('Datos del invitado actualizados con éxito.', 'success')
        except:
            db.session.rollback()
            flash('Error al actualizar los datos del invitado.', 'danger')
        
        # Redirigimos a la lista de invitados del evento al que pertenece
        return redirect(url_for('detalle_evento', evento_id=invitado_a_editar.evento_id))

    # Si se accede a la URL (método GET), mostramos el formulario con los datos actuales
    return render_template('edit_invitado.html', invitado=invitado_a_editar)

@app.route('/evento/<int:evento_id>/upload', methods=['GET', 'POST'])
@login_required
@roles_required('Administrador', 'Editor')
def upload_masivo(evento_id):
    evento = Evento.query.get_or_404(evento_id)
    if current_user.role == 'Editor' and evento not in current_user.eventos_asignados:
        abort(403)
    if request.method == 'POST':
        if 'file' not in request.files or request.files['file'].filename == '':
            flash('No se seleccionó ningún archivo.', 'danger')
            return redirect(request.url)

        file = request.files['file']
        
        # 1. VALIDAMOS LA EXTENSIÓN
        if file and (file.filename.endswith('.csv') or file.filename.endswith('.xlsx')):
            try:
                if file.filename.endswith('.csv'):
                    # Lógica existente para CSV
                    stream = io.StringIO(file.stream.read().decode("UTF-8"), newline=None)
                    reader = csv.reader(stream)
                    next(reader, None) # Omitir cabecera
                    data = list(reader)
                else:
                    # NUEVA LÓGICA PARA EXCEL
                    # Leemos el archivo excel en un DataFrame de pandas
                    df = pd.read_excel(file)
                    # Convertimos el DataFrame a una lista de listas para usar el mismo bucle
                    data = df.values.tolist()

                count = 0
                for row in data:
                    if len(row) < 7: continue
                    
                    # Convertimos todos los elementos a string y quitamos espacios
                    row_str = [str(item).strip() if pd.notna(item) else "" for item in row]
                    
                    nuevo_invitado = Invitado(
                        apellidos=row_str[0],
                        nombres=row_str[1],
                        titulo=row_str[2],
                        invita=row_str[3],
                        cargo_funcion=row_str[4],
                        palco=row_str[5],
                        estacionamiento=row_str[6],
                        evento_id=evento.id
                    )
                    db.session.add(nuevo_invitado)
                    count += 1
                
                db.session.commit()
                flash(f'¡Carga masiva completada! Se agregaron {count} nuevos invitados.', 'success')
            except Exception as e:
                db.session.rollback()
                flash(f'Ocurrió un error al procesar el archivo: {e}', 'danger')
            
            return redirect(url_for('detalle_evento', evento_id=evento.id))
        else:
            flash('Formato de archivo no válido. Por favor, suba un archivo .csv o .xlsx', 'warning')

    # Renombramos la plantilla que se renderiza
    return render_template('upload_masivo.html', evento=evento)

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    eventos = Evento.query.order_by(Evento.nombre_evento).all()
    selected_evento = None
    stats = {}

    evento_id = request.form.get('evento_id')
    if evento_id:
        selected_evento = Evento.query.get_or_404(evento_id)
        
        # Total de lecturas QR para este evento
        total_qr_scans = ScanLog.query.filter_by(evento_id=evento_id).count()
        # Lecturas QR válidas (éxito o duplicado)
        correct_qr_reads = ScanLog.query.filter(ScanLog.evento_id == evento_id, ScanLog.status.in_(['success', 'warning_duplicate'])).count()
        # Errores en la lectura de QR (no se puede implementar fácilmente sin un invitado, lo calculamos como el total menos las válidas)
        error_qr_reads = total_qr_scans - correct_qr_reads # Simplificación
        # Confirmados manualmente
        manual_confirmations = Invitado.query.filter_by(evento_id=evento_id, metodo_ingreso='Manual').count()

        stats = {
            "total_invitados": len(selected_evento.invitados),
            "total_ingresos": Invitado.query.filter(Invitado.evento_id == evento_id, Invitado.fecha_ingreso.isnot(None)).count(),
            "total_qr_scans": total_qr_scans,
            "correct_qr_reads": correct_qr_reads,
            "error_qr_reads": error_qr_reads,
            "manual_confirmations": manual_confirmations
        }

    return render_template('dashboard.html', 
                           eventos=eventos, 
                           selected_evento=selected_evento,
                           stats=stats)

@app.cli.command("init-db")
def init_db_command():
    """Crea las tablas de la base de datos."""
    db.create_all()
    print("✅ Base de datos inicializada y tablas creadas.")

@app.cli.command("create-users")
def create_users():
    """Crea los usuarios iniciales (superusuario, admin, editor, consultor)."""

    # Crear Superusuario
    hashed_password_super = bcrypt.generate_password_hash('h4ns3n').decode('utf-8')
    super_user = User(username='superadmin', password=hashed_password_super, role='Superusuario')
    db.session.add(super_user)

    # Crear Administrador
    hashed_password_admin = bcrypt.generate_password_hash('s3gn').decode('utf-8')
    admin_user = User(username='admin', password=hashed_password_admin, role='Administrador')
    db.session.add(admin_user)

    # Crear Editor
    hashed_password_editor = bcrypt.generate_password_hash('ed1torsgen').decode('utf-8')
    editor_user = User(username='editor', password=hashed_password_editor, role='Editor')
    db.session.add(editor_user)

    # Crear Consultor
    hashed_password_consultor = bcrypt.generate_password_hash('sgen').decode('utf-8')
    consultor_user = User(username='consultor', password=hashed_password_consultor, role='Consultor')
    db.session.add(consultor_user)

    # Guardar todos los cambios
    db.session.commit()
    print("✅ Usuarios superadmin, admin, editor y consultor creados con éxito.")

@app.route('/evento/editar/<int:evento_id>', methods=['GET', 'POST'])
@login_required
@roles_required('Superusuario', 'Administrador', 'Editor')
def edit_evento(evento_id):
    evento = Evento.query.get_or_404(evento_id)

    # Un editor solo puede editar eventos que tiene asignados
    if current_user.role == 'Editor' and evento not in current_user.eventos_asignados:
        abort(403) # Prohibido

    if request.method == 'POST':
        nuevo_nombre = request.form.get('nombre_evento')
        if nuevo_nombre:
            evento.nombre_evento = nuevo_nombre
            db.session.commit()
            flash('El nombre del evento ha sido actualizado con éxito.', 'success')
            return redirect(url_for('gestionar_eventos'))
        else:
            flash('El nombre del evento no puede estar vacío.', 'danger')

    return render_template('edit_evento.html', evento=evento)

# --- 4. INICIALIZACIÓN ---
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', debug=True)