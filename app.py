import os
import sys
import argparse
import logging
import random
import socket
from pathlib import Path
from flask import Flask, jsonify, send_from_directory, request

# Load environment variables from .env if available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

def create_app() -> Flask:
    """
    Flask application factory.
    Initializes the Flask app, configures middleware, registers blueprints,
    and sets up routes for the carpool backend.
    """
    app = Flask(__name__)

    # Configure app settings
    app.config['JSON_SORT_KEYS'] = False  # Preserve order in JSON responses

    # Security: Load sensitive keys from environment variables
    openai_api_key = os.getenv("OPENAI_API_KEY")
    if not openai_api_key:
        logging.warning("OPENAI_API_KEY is not set in environment variables.")

    # Middleware example: simple request logging
    @app.before_request
    def log_request_info():
        # Log method and path without sensitive data
        logging.debug(f"Incoming request: {request.method} {request.path}")

    # Health check endpoint
    @app.route("/api/health", methods=["GET"])
    def health_check():
        return jsonify({"status": "ok"})

    # Serve smoke-test HTML at root
    @app.route("/", methods=["GET"])
    def serve_smoke_test():
        base_dir = Path(__file__).resolve().parent
        filename = "test_index.html"
        file_path = base_dir / filename
        if not file_path.is_file():
            logging.error(f"Smoke test file '{filename}' not found in {base_dir}")
            return "Smoke test file not found.", 500
        return send_from_directory(str(base_dir), filename)

    # Register additional blueprints here as the app grows
    # e.g. from app.auth import auth_bp; app.register_blueprint(auth_bp, url_prefix="/api/auth")

    return app


def find_free_port() -> int:
    """
    Find a free port on localhost by binding to port 0.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]


def parse_cli_args():
    """
    Parse command line arguments for host and port.
    """
    parser = argparse.ArgumentParser(description="Run the Carpool Flask backend server.")
    parser.add_argument("--host", type=str, default="0.0.0.0",
                        help="Host IP to listen on (default: 0.0.0.0)")
    parser.add_argument("--port", type=int,
                        help="Port number to listen on (default: env PREVIEW_SERVER_PORT or PORT or random free port)")
    args = parser.parse_args()
    return args.host, args.port


app = create_app()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)]
    )

    host, port = parse_cli_args()

    # Determine port precedence: CLI arg > PREVIEW_SERVER_PORT > PORT > random free port
    if port is None:
        port_env = os.getenv("PREVIEW_SERVER_PORT") or os.getenv("PORT")
        if port_env and port_env.isdigit():
            port = int(port_env)
        else:
            port = find_free_port()

    logging.info(f"Starting Carpool Flask backend on {host}:{port}")
    # Run with debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)