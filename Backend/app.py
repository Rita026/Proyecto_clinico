import sys 
import os 
import base64 

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
# ------------------------------------------

from flask import Flask, request, jsonify
from flask_cors import CORS
from security.crypto_utils import (
    generate_aes_key, 
    aes_encrypt, 
    aes_decrypt, 
    calculate_sha256_hash, 
    rsa_encrypt_key, 
    rsa_decrypt_key, 
    rsa_sign, 
    rsa_verify, 
    generate_rsa_keypair, 
    load_public_key,
    hash_password,
    verify_password
)

app = Flask(__name__)
CORS(app) # Permite que el Frontend acceda a la API

SERVER_PRIV_KEY, SERVER_PUB_KEY = generate_rsa_keypair()
SERVER_PUB_PEM = load_public_key(SERVER_PUB_KEY)
DB = {}
DOCTOR_PRIV_KEY, DOCTOR_PUB_KEY = generate_rsa_keypair()
DOCTOR_PUB_PEM = load_public_key(DOCTOR_PUB_KEY)

USER_DB = {}

@app.route('/api/record/save', methods=['POST'])
def save_record():
    """Endpoint para cifrar y almacenar un nuevo Historial Médico."""
    data = request.json
    record_id = data.get('id')
    hme_text = data.get('content')
    
    if not hme_text or not record_id:
        return jsonify({"message": "Faltan datos."}), 400

    hme_bytes = hme_text.encode('utf-8')
    
    # --- PROCESO DE SEGURIDAD ---
    
    # 1. Cifrado Simétrico (AES)
    session_key = generate_aes_key()
    iv, cipher_hme, tag = aes_encrypt(hme_bytes, session_key)
    
    # 2. Hash (SHA-256) y Firma Digital (RSA)
    data_hash = calculate_sha256_hash(hme_bytes)
    signature = rsa_sign(data_hash, DOCTOR_PRIV_KEY)
    
    # 3. Cifrado Asimétrico (RSA) de la Clave Simétrica
    encrypted_key = rsa_encrypt_key(session_key, SERVER_PUB_PEM)
    
    # Almacenamiento
    DB[record_id] = {
        'HME_Cifrado': base64.b64encode(cipher_hme).decode(),
        'IV': base64.b64encode(iv).decode(),
        'Tag': base64.b64encode(tag).decode(),
        'Clave_Cifrada': base64.b64encode(encrypted_key).decode(),
        'Firma_Digital': base64.b64encode(signature).decode(),
        'Doctor_Public_Key': DOCTOR_PUB_PEM.decode()
    }
    
    return jsonify({"message": "Historial Cifrado y Guardado con éxito.", "id": record_id}), 201

@app.route('/api/record/view/<record_id>', methods=['GET'])
def view_record(record_id):
    """Endpoint para recuperar, descifrar y verificar el Historial Médico."""
    stored_data = DB.get(record_id)
    if not stored_data:
        return jsonify({"message": "Historial no encontrado."}), 404

    # --- PROCESO DE RECUPERACIÓN Y VERIFICACIÓN ---
    
    try:
        # 1. Descifrado Asimétrico (RSA) de la Clave Simétrica
        retrieved_key_bytes = base64.b64decode(stored_data['Clave_Cifrada'])
        retrieved_session_key = rsa_decrypt_key(retrieved_key_bytes, SERVER_PRIV_KEY)
        
        # 2. Descifrado Simétrico (AES) del HME
        retrieved_iv = base64.b64decode(stored_data['IV'])
        retrieved_cipher_hme = base64.b64decode(stored_data['HME_Cifrado'])
        retrieved_tag = base64.b64decode(stored_data['Tag'])
        
        decrypted_hme_bytes = aes_decrypt(
            retrieved_iv, retrieved_cipher_hme, retrieved_tag, retrieved_session_key
        )
        decrypted_hme_text = decrypted_hme_bytes.decode('utf-8')
        
        # 3. Verificación de Integridad y Autenticidad
        retrieved_hash = calculate_sha256_hash(decrypted_hme_bytes)
        retrieved_signature = base64.b64decode(stored_data['Firma_Digital'])
        retrieved_doctor_pub_pem = stored_data['Doctor_Public_Key'].encode('utf-8')
        
        signature_ok = rsa_verify(retrieved_hash, retrieved_signature, retrieved_doctor_pub_pem)
        
        if not signature_ok:
            raise ValueError("Firma digital inválida. Los datos podrían haber sido alterados.")

        return jsonify({
            "message": "Historial descifrado y verificado.",
            "content": decrypted_hme_text,
            "signature_status": "Verificado OK"
        })
        
    except Exception as e:
        return jsonify({"message": f"Error de seguridad: {str(e)}", "signature_status": "FALLÓ"}), 500

@app.route('/api/auth/register', methods=['POST'])
def register_user():
    """Endpoint para registrar un nuevo usuario y hashear su contraseña."""
    data = request.json
    user_id = data.get('user_id')
    password = data.get('password')
    
    if not user_id or not password:
        return jsonify({"message": "Faltan ID de usuario o contraseña."}), 400

    if user_id in USER_DB:
        return jsonify({"message": "El usuario ya existe."}), 409

    # Utiliza la función hash_password (Argon2) para almacenar de forma segura
    hashed_pwd = hash_password(password)
    
    USER_DB[user_id] = hashed_pwd
    
    print(f"Usuario registrado: {user_id}. Hash almacenado (Argon2): {hashed_pwd[:20]}...")
    
    return jsonify({"message": "Usuario registrado con éxito. Contraseña hasheada."}), 201

@app.route('/api/auth/login', methods=['POST'])
def login_user():
    """Endpoint para verificar las credenciales del usuario."""
    data = request.json
    user_id = data.get('user_id')
    password = data.get('password')
    
    if not user_id or not password:
        return jsonify({"message": "Faltan credenciales."}), 400

    stored_hash = USER_DB.get(user_id)
    if not stored_hash:
        return jsonify({"message": "Usuario o contraseña incorrectos."}), 401
    is_valid, new_hash = verify_password(stored_hash, password)
    
    if is_valid:
        if new_hash:
            USER_DB[user_id] = new_hash
            print(f"Contraseña de {user_id} re-hasheada y actualizada.")
        
        return jsonify({"message": "Inicio de sesión exitoso.", "token": "JWT_SIMULADO"}), 200
    else:
        return jsonify({"message": "Usuario o contraseña incorrectos."}), 401

if __name__ == '__main__':
    app.run(debug=True, port=5000)