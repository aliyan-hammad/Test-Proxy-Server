from flask import Flask, request, jsonify
from flask_cors import CORS
import logging
import socket
import ssl
import re
import base64
from datetime import datetime, timezone

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend requests

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@app.route('/testproxy', methods=['POST'])
def validate_proxy():
    """
    Validation proxy endpoint
    Receives POST requests from frontend with proxy configuration
    Validates: hostname (DNS), port, username, password, TLS certificate expiry,
    performs TCP connect and proxy auth handshake (HTTP or HTTPS) to validate credentials.
    """
    try:
        # Get JSON data from request
        data = request.get_json()

        if not data:
            return jsonify({
                'ok': False,
                'error': 'No data provided'
            }), 400

        logger.info(f"Proxy validation request received: {data}")
        # Extract and validate required fields
        hostname = data.get('server', '').strip()
        port = data.get('port')
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()
        label = data.get('_name', '').strip()
        protocol = (data.get('protocol') or '').strip().lower()

        # Validate hostname exists (DNS lookup)
        if not hostname:
            return jsonify({
                'ok': False,
                'error': 'Hostname is required',
            }), 400 
        else:
            dns_valid, dns_error = validate_hostname_dns(hostname)
            if not dns_valid:
                return jsonify({
                    'ok': False,
                    'error': [dns_error],
                }), 400
        # Validate port
        if port is None or int(port) < 1 or int(port) > 65535:
            return jsonify({
                'ok': False,
                'error': 'Port is required and must be an integer between 1 and 65535',
            }), 400
        # Validate username
        if not username:
            return jsonify({
                'ok': False,
                'error': 'Username is required',
            }), 400

        # Validate password
        if not password:
            return jsonify({
                'ok': False,
                'error': 'Password is required',
            }), 400

        # Validate label
        if not label:
            return jsonify({
                'ok': False,
                'error': 'Label (_name) is required',
            }), 400 

        # If still no blocking errors, validate TCP connect and proxy auth
        port_num = int(port)
        # Perform proxy handshake based on protocol
        if protocol == 'https' or protocol == 'http':
            ok, msg = check_tcp_tls_auth(protocol, hostname, port_num, username, password, timeout=5)
            if not ok:
                return jsonify({
                    'ok': False,
                    'error': msg
                }), 400
        else:
            return jsonify({
                'ok': False,
                'error': f'Unsupported protocol: {protocol}. Only "http" and "https" are supported.'
            }), 400

        return jsonify({
            'ok': True,
            'message': 'Proxy validation passed',
            'data': {
                'hostname': hostname,
                'port': int(port),
                'username': username,
                'label': label,
                'protocol': protocol}
        }), 200

    except Exception as e:
        logger.exception("Error in validation")
        return jsonify({
            'ok': False,
            'error': f'Internal server error: {str(e)}'
        }), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'server': 'Running'
    }), 200


def validate_hostname_dns(hostname):
    """
    Validate hostname by performing DNS lookup
    Returns: (is_valid, error_message)
    """
    try:
        hostname = hostname.replace('http://', '').replace('https://', '')
        hostname = hostname.split(':')[0]
        ip_address = socket.gethostbyname(hostname)
        logger.info(f"DNS lookup successful for {hostname}: {ip_address}")
        return True, None

    except socket.gaierror as e:
        error_msg = f'Invalid hostname"{hostname}": {str(e)}'
        logger.warning(error_msg)
        return False, error_msg
    except Exception as e:
        error_msg = f'Hostname validation error: {str(e)}'
        logger.error(error_msg)
        return False, error_msg

def check_tcp_tls_auth(protocol, hostname, port, username, password, timeout=5):
    """Perform a simple HTTP proxy request with Proxy-Authorization header to validate credentials."""
    try:
        hostname_clean = hostname.replace('http://', '').replace('https://', '').split(':')[0]
        port = int(port)
        sock = socket.create_connection((hostname_clean, port), timeout=timeout)
        #passing the already opened socket to make handshake to avoid double connection and network latency increasement.
        if protocol == 'https':
            context = ssl.create_default_context()
        try:
            sock = context.wrap_socket(sock, server_hostname=hostname_clean)
        except ssl.SSLError as e:
            error_msg = f'SSL error for {hostname}:{port} - {str(e)}'
            logger.error(error_msg)
            if 'wrong version number' in error_msg:
                error_msg = f'Protocol mismatch: server at {hostname}:{port} may expect HTTP instead of HTTPS'
                return False, error_msg
            elif 'certificate has expired' in error_msg:
                error_msg = f'SSL certificate has expired for {hostname}:{port}'
                return False, error_msg
            return False, error_msg
        
        #check certificate validity for logging purposes only.
        cert = sock.getpeercert()
        if cert:
            ok, message = cert_validity(cert, hostname_clean)
            if not ok:
                sock.close()
                return False, message
        # Use a known public HTTP host as target
        target_host = 'example.com'
        auth_header = ''
        if username and password:
            token = base64.b64encode(f"{username.strip()}:{password.strip()}".encode()).decode()
            auth_header = f"Proxy-Authorization: Basic {token}\r\n"

        req = (
            f"GET http://{target_host}/ HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"{auth_header}Connection: close\r\n\r\n"
        ).encode()
        with sock:
            sock.sendall(req)
            resp = sock.recv(8192)
            sock.close()

        if not resp:
            if protocol == 'http':
                logger.warning(f'No response from HTTP proxy {hostname_clean}:{port}')
                return False, 'Protocol mismatch Or Server closed connection without response'
            return False, 'Server closed connection without response'

        # Read status line
        first_line = resp.split(b'\r\n', 1)[0].decode(errors='ignore')
        logger.info(f'Proxy response status line: {first_line}')
        m = re.match(r'HTTP/\d\.\d\s+(\d+)', first_line)
        if m:
            status = int(m.group(1))
            if status == 407:
                return False, f'Proxy authentication failed (407)'
            if status == 406:
                return False, f'No available server found (406) - check username/password'
            if status >= 400:
                return False, f'Proxy error response: {status}'
            return True, f'Proxy responded with status {status}'

        return False, 'Unexpected Proxy response'

    except socket.timeout:
        return False, f'Connection timeout to proxy {hostname}:{port}'
    except Exception as e:
        logger.exception('Proxy auth check error')
        return False, f'Proxy auth check error: {str(e)}'


def cert_validity(cert, hostname):
    """
    Analyzes certificate data for expiry and warnings.
    """
    try:
        expiry_str = cert.get('notAfter')
        if not expiry_str:
            return False, 'Certificate expiry date not found'

        # Convert the string format 'Feb  4 23:59:59 2026 GMT' to datetime
        naive_expiry = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
        expiry_date = naive_expiry.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        
        if expiry_date < now:
            return False, f'TLS certificate expired on {expiry_date.strftime("%Y-%m-%d")}'

        days_remaining = (expiry_date - now).days
        
        # Logic for "Warnings" vs "Success"
        if days_remaining < 30:
            msg = f'Warning: Certificate expires in {days_remaining} days'
            logger.warning(f'{hostname}: {msg}')
            return True, msg # Still return True because the proxy is usable

        success_msg = f'Valid until {expiry_date.strftime("%Y-%m-%d")}'
        logger.info(f'{hostname} SSL: {success_msg}')
        return True, success_msg

    except Exception as e:
        return False, f'Parsing error: {str(e)}'


if __name__ == '__main__':
    # Run the Flask app
    # Change debug=False for production
    app.run(host='0.0.0.0', port=5000, debug=True)
