import os
import logging
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Blueprint,
    current_app,
    jsonify,
    request,
    session,
    g,
)
from werkzeug.security import generate_password_hash, check_password_hash
import jwt

# Configure logger for this module
logger = logging.getLogger(__name__)

# Blueprint for auth routes
auth_bp = Blueprint('auth', __name__, url_prefix='/auth')


class AuthService:
    """
    Service layer encapsulating user authentication and profile management.
    Handles registration, login, logout, token/session management, and profile updates.
    """

    def __init__(self, secret_key: str, token_expiration_minutes: int = 60):
        self.secret_key = secret_key
        self.token_expiration_minutes = token_expiration_minutes
        # In-memory user store for demonstration; replace with persistent DB in production
        self._users = {}

    def register_user(self, username: str, email: str, password: str) -> dict:
        username = username.lower().strip()
        email = email.lower().strip()

        if not username or not email or not password:
            logger.debug("Registration failed due to missing fields")
            raise ValueError("Username, email, and password are required.")

        if username in self._users:
            logger.debug(f"Registration failed: username '{username}' already exists")
            raise ValueError("Username already exists.")

        if any(user['email'] == email for user in self._users.values()):
            logger.debug(f"Registration failed: email '{email}' already registered")
            raise ValueError("Email already registered.")

        password_hash = generate_password_hash(password)
        user = {
            'username': username,
            'email': email,
            'password_hash': password_hash,
            'created_at': datetime.utcnow(),
            'profile': {
                'full_name': '',
                'phone': '',
                'preferences': {},
            },
        }
        self._users[username] = user
        logger.info(f"User registered: {username}")
        return {'username': username, 'email': email}

    def authenticate_user(self, username_or_email: str, password: str) -> dict:
        username_or_email = username_or_email.lower().strip()
        user = None

        # Find user by username or email
        if username_or_email in self._users:
            user = self._users[username_or_email]
        else:
            for u in self._users.values():
                if u['email'] == username_or_email:
                    user = u
                    break

        if not user:
            logger.debug(f"Authentication failed: user '{username_or_email}' not found")
            raise ValueError("Invalid username/email or password.")

        if not check_password_hash(user['password_hash'], password):
            logger.debug(f"Authentication failed: incorrect password for user '{username_or_email}'")
            raise ValueError("Invalid username/email or password.")

        token = self._generate_token(user['username'])
        logger.info(f"User authenticated: {user['username']}")
        return {'token': token, 'username': user['username'], 'email': user['email']}

    def _generate_token(self, username: str) -> str:
        payload = {
            'sub': username,
            'iat': datetime.utcnow(),
            'exp': datetime.utcnow() + timedelta(minutes=self.token_expiration_minutes),
        }
        token = jwt.encode(payload, self.secret_key, algorithm='HS256')
        return token

    def verify_token(self, token: str) -> dict:
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=['HS256'])
            username = payload.get('sub')
            if username not in self._users:
                logger.debug(f"Token verification failed: user '{username}' not found")
                raise ValueError("Invalid token: user does not exist.")
            return self._users[username]
        except jwt.ExpiredSignatureError:
            logger.debug("Token verification failed: token expired")
            raise ValueError("Token expired.")
        except (jwt.InvalidTokenError, Exception) as e:
            logger.debug(f"Token verification failed: {str(e)}")
            raise ValueError("Invalid token.")

    def update_profile(self, username: str, profile_data: dict) -> dict:
        if username not in self._users:
            logger.debug(f"Profile update failed: user '{username}' not found")
            raise ValueError("User not found.")

        user = self._users[username]
        profile = user.get('profile', {})

        # Only allow certain fields to be updated
        allowed_fields = {'full_name', 'phone', 'preferences'}
        for key, value in profile_data.items():
            if key in allowed_fields:
                profile[key] = value

        user['profile'] = profile
        logger.info(f"Profile updated for user: {username}")
        return profile


def init_auth(app):
    """
    Initialize the authentication blueprint and register it with the Flask app.
    """
    secret_key = os.getenv('JWT_SECRET_KEY')
    if not secret_key:
        raise RuntimeError("JWT_SECRET_KEY environment variable not set")

    token_expiration = int(os.getenv('JWT_TOKEN_EXPIRATION_MINUTES', '60'))

    auth_service = AuthService(secret_key=secret_key, token_expiration_minutes=token_expiration)

    # Attach auth_service to app context for access in routes
    app.auth_service = auth_service

    # Register blueprint
    app.register_blueprint(auth_bp)


def token_required(f):
    """
    Decorator to protect routes that require a valid JWT token.
    """

    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get('Authorization', None)
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ')[1]

        if not token:
            return jsonify({'error': 'Token is missing'}), 401

        try:
            user = current_app.auth_service.verify_token(token)
            g.current_user = user
        except ValueError as e:
            return jsonify({'error': str(e)}), 401

        return f(*args, **kwargs)

    return decorated


@auth_bp.route('/register', methods=['POST'])
def register():
    """
    Register a new user.
    Expected JSON payload: { "username": str, "email": str, "password": str }
    """
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Missing JSON payload'}), 400

    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '')

    if not username or not email or not password:
        return jsonify({'error': 'Username, email, and password are required'}), 400

    try:
        user_info = current_app.auth_service.register_user(username, email, password)
        return jsonify({'message': 'User registered successfully', 'user': user_info}), 201
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        logger.error(f"Unexpected error during registration: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@auth_bp.route('/login', methods=['POST'])
def login():
    """
    Authenticate user and return JWT token.
    Expected JSON payload: { "username_or_email": str, "password": str }
    """
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Missing JSON payload'}), 400

    username_or_email = data.get('username_or_email', '').strip()
    password = data.get('password', '')

    if not username_or_email or not password:
        return jsonify({'error': 'Username/email and password are required'}), 400

    try:
        auth_result = current_app.auth_service.authenticate_user(username_or_email, password)
        return jsonify({'message': 'Login successful', 'token': auth_result['token'], 'user': {
            'username': auth_result['username'],
            'email': auth_result['email'],
        }}), 200
    except ValueError as e:
        return jsonify({'error': str(e)}), 401
    except Exception as e:
        logger.error(f"Unexpected error during login: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@auth_bp.route('/logout', methods=['POST'])
@token_required
def logout():
    """
    Logout endpoint.
    Since JWT is stateless, logout can be handled client-side by discarding the token.
    Optionally, implement token blacklisting here.
    """
    # For stateless JWT, just inform client to discard token
    return jsonify({'message': 'Logout successful'}), 200


@auth_bp.route('/profile', methods=['GET'])
@token_required
def profile():
    """
    Get current user's profile.
    """
    user = g.current_user
    profile_data = user.get('profile', {})
    safe_profile = {
        'username': user['username'],
        'email': user['email'],
        'full_name': profile_data.get('full_name', ''),
        'phone': profile_data.get('phone', ''),
        'preferences': profile_data.get('preferences', {}),
        'created_at': user.get('created_at').isoformat() if user.get('created_at') else None,
    }
    return jsonify({'profile': safe_profile}), 200


@auth_bp.route('/profile', methods=['PUT'])
@token_required
def update_profile():
    """
    Update current user's profile.
    Expected JSON payload: { "full_name": str, "phone": str, "preferences": dict }
    """
    user = g.current_user
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Missing JSON payload'}), 400

    try:
        updated_profile = current_app.auth_service.update_profile(user['username'], data)
        return jsonify({'message': 'Profile updated successfully', 'profile': updated_profile}), 200
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        logger.error(f"Unexpected error during profile update: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500