# Flask Proxy Validation Server

A Flask HTTP server that validates proxy configurations from frontend requests. This server validates hostname (DNS lookup), port, username, password, and checks TLS certificate expiry.

## Features

- POST endpoint for proxy validation (`/testproxy`)
- DNS lookup verification for hostnames
- Port number validation (1-65535)
- Username and password validation
- TLS/SSL certificate expiry checking
- Certificate expiry warnings (30-day window)
- CORS enabled for cross-origin requests
- Health check endpoint (`/health`)
- Comprehensive error handling and logging

## Setup Instructions

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the Server

```bash
python app.py
```

The server will start on `http://0.0.0.0:5000`

## API Endpoints

### POST /testproxy
Validates proxy configuration sent from the frontend.

**Request Payload:**
```json
{
  "protocol": "http/https/socks5",
  "server": "example.com",
  "port": 8443,
  "username": "proxy_user",
  "password": "proxy_password",
  "_name": "my_proxy_label"
}
```

**Success Response (200):**
```json
{
  "ok": true,
  "message": "Proxy validation passed",
  "data": {
    "hostname": "example.com",
    "port": 8443,
    "username": "proxy_user",
    "label": "my_proxy_label",
    "tls_status": "verified"
  }
}
```

**Error Response (400):**
```json
{
  "ok": false,
  "errors": [
    "DNS lookup failed for hostname \"invalid.com\": Name or service not known",
    "Port must be between 1 and 65535, got 99999"
  ]
}
```

### GET /health
Health check endpoint to verify server is running.

**Response (200):**
```json
{
  "status": "healthy",
  "server": "Running"
}
```

## Validation Steps

1. **Hostname Validation**: Performs DNS lookup to verify hostname exists
2. **Port Validation**: Checks port is numeric and within range (1-65535)
3. **Username & Password**: Verifies both fields are provided and non-empty and also make a authorization handshake for authentication validation
4. **Label Validation**: Ensures proxy label (_name) is provided
5. **TLS Certificate Check**: Connects to hostname:port and verifies:
   - Certificate is not expired
   - Certificate will expire in more than 30 days (warning if less)
   - Returns certificate expiry date

## Frontend Usage Example

```javascript
// Based on your existing code
const payload = {
  protocol: "http",
  server: "proxy.example.com",
  port: 8080,
  username: "user",
  password: "pass",
  _name: "proxy_config_1"
};

fetch('http://57.128.167.31:5000/testproxy', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json'
  },
  body: JSON.stringify(payload)
})
.then(response => response.json())
.then(data => {
  if (data.ok) {
    console.log('Proxy validated successfully:', data.data);
  } else {
    console.log('Validation errors:', data.errors);
  }
})
.catch(error => console.error('Error:', error));
```

## Possible Validation Errors

- `DNS lookup failed for hostname`: Hostname doesn't exist
- `Port must be between 1 and 65535`: Invalid port number
- `Username is required`: Username field is empty
- `Password is required`: Password field is empty
- `Authentication failed (407)`: Password is incorrect
- `no available server found`: Username is incorrect
- `Label (_name) is required`: Label field is empty
- `TLS certificate has expired`: SSL certificate expired
- `Warning: TLS certificate will expire in X days`: Certificate expiry within 30 days
- `Connection timeout`: Unable to connect to hostname:port for TLS check
- `SSL error`: SSL/TLS handshake failed

## Production Deployment

For production:
1. Change `debug=False` in `app.py`
2. Use a production WSGI server like Gunicorn:
   ```bash
   pip install gunicorn
   gunicorn -w 4 -b 0.0.0.0:5000 app:app
   ```
3. Set up proper error handling and logging
4. Use HTTPS/SSL for the server itself
5. Implement rate limiting for security
