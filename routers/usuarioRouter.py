from models.personaModel import Persona
from database import db
import secrets
from flask import Blueprint, request, jsonify
from controllers.usuarioController import UsuarioController
from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity
from models.usuarioModel import Usuario

usuarioRuta = Blueprint('usuarioRuta', __name__)

@usuarioRuta.route('/api/usuarios', methods=['POST'])
def registrarUsuario():

    if request.content_type and 'multipart/form-data' in request.content_type:
        data = request.form.to_dict()
        fileFoto = request.files.get('fileFoto')
    else:
        data = request.get_json() or {}
        fileFoto = None

    resultado, status_code = UsuarioController.registrarUsuario(data, fileFoto)

    return jsonify(resultado), status_code


@usuarioRuta.route('/api/auth/login', methods=['POST'])
def login():

    data = request.get_json() or {}

    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({
            "error": "Se requiere username y password"
        }), 400

    resultado = UsuarioController.validarCredenciales(
        username,
        password
    )

    if isinstance(resultado, tuple):
        return jsonify(resultado[0]), resultado[1]

    usuario = resultado

    tokenAcceso = create_access_token(
        identity=str(usuario.idUsuario)
    )

    return jsonify({
        "mensaje": "Inicio de sesión exitoso",
        "tokenAcceso": tokenAcceso,
        "usuario": usuario.toDict()
    }), 200


# Recuperar contraseña
@usuarioRuta.route('/api/auth/recuperar', methods=['POST'])
def recuperarPassword():

    data = request.get_json() or {}
    correo = data.get('correo')

    if not correo:
        return jsonify({"error": "Ingrese el correo"}), 400

    persona = Persona.query.filter_by(correo=correo).first()

    if persona and persona.usuarios:
        usuario = persona.usuarios
        password = secrets.token_urlsafe(12)

        if UsuarioController.enviarCredencialesAlCorreo(
            correo, usuario.username, password
        ):
            usuario.setPassword(password)
            db.session.commit()

    return jsonify({
        "mensaje": "Si el correo existe, recibirá una contraseña temporal"
    }), 200

# Consultar tipo de usuario
@usuarioRuta.route('/api/auth/tipo', methods=['GET'])
@jwt_required()
def consultarTipo():

    idUsuario = int(get_jwt_identity())
    usuario = db.session.get(Usuario, idUsuario)

    if not usuario:
        return jsonify({"error": "Usuario no encontrado"}), 404

    return jsonify({"tipo": usuario.tipo}), 200