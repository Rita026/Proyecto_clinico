import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Inicializa el hasheador de contraseñas con Argon2
ph = PasswordHasher()


# --- 1. HASHING SEGURO PARA CONTRASEÑAS (Argon2) ---

def hash_password(password: str) -> str:
    """
    Genera un hash seguro de la contraseña usando Argon2.
    Argon2 es la función de hash recomendada para contraseñas.
    Incluye salting y múltiples iteraciones automáticamente.
    """
    return ph.hash(password)

def verify_password(hashed_password: str, password: str):
    """
    Verifica si una contraseña en texto plano coincide con el hash almacenado.
    Retorna (True, nuevo_hash) si es válido y necesita rehash, 
    (True, None) si es válido y no necesita rehash, o 
    (False, None) si no es válido.
    """
    try:
        ph.verify(hashed_password, password)
        
        # 1. Si la verificación es exitosa, revisamos si necesita rehash
        if ph.check_needs_rehash(hashed_password):
            # 1a. Válido y necesita rehash (devolvemos True y el nuevo hash)
            return True, ph.hash(password) 
        
        # 1b. Válido y NO necesita rehash (devolvemos True y None)
        return True, None 
        
    except VerifyMismatchError:
        # 2. La contraseña no coincide
        return False, None
        
    except Exception as e:
        # 3. Cualquier otro error
        print(f"Error durante la verificación de contraseña: {e}")
        return False, None


# --- 2. CIFRADO SIMÉTRICO: AES (Para el Historial Médico) ---

def generate_aes_key():
    """Genera una clave simétrica AES de 256 bits."""
    return os.urandom(32) # 32 bytes = 256 bits

def aes_encrypt(data: bytes, key: bytes):
    """Cifra los datos (el HME) usando AES en modo GCM (con autenticación)."""
    # GCM requiere un IV (Initialization Vector) y un Tag para autenticación
    iv = os.urandom(12) # 96 bits recomendado para GCM
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    # Los datos cifrados y el tag se retornan
    ciphertext = encryptor.update(data) + encryptor.finalize()
    return iv, ciphertext, encryptor.tag

def aes_decrypt(iv: bytes, ciphertext: bytes, tag: bytes, key: bytes):
    """Descifra y verifica la autenticidad de los datos usando AES-GCM."""
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    
    # Si la integridad no es correcta, esta línea lanzará una excepción
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext


# --- 3. ALGORITMOS HASH: SHA-256 (Para la Integridad del HME) ---

def calculate_sha256_hash(data: bytes):
    """Calcula el hash SHA-256 de los datos."""
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(data)
    return digest.finalize()


# --- 4. CIFRADO ASIMÉTRICO: RSA (Para Firmas y Claves Simétricas) ---

def generate_rsa_keypair():
    """Genera un par de claves RSA (privada y pública)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key

def load_public_key(public_key):
    """Serializa la clave pública a bytes para compartirla/almacenarla."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def rsa_encrypt_key(data: bytes, public_key_pem: bytes):
    """Cifra la CLAVE SIMÉTRICA (pequeña) usando la clave pública RSA del destinatario."""
    public_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
    ciphertext = public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return ciphertext

def rsa_decrypt_key(ciphertext: bytes, private_key):
    """Descifra la CLAVE SIMÉTRICA usando la clave privada RSA."""
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext


# --- 5. FIRMA DIGITAL (Para la Autoría del Médico) ---

def rsa_sign(data_hash: bytes, private_key):
    """Firma el hash de los datos usando la clave privada del médico (autor)."""
    # Se usa directamente el método 'sign' de la clave privada
    signature = private_key.sign(
        data_hash, # El hash de los datos a firmar
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature # Retorna la firma

def rsa_verify(data_hash: bytes, signature: bytes, public_key_pem: bytes):
    """Verifica la firma usando la clave pública del médico."""
    public_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
    
    try:
        # Se usa directamente el método 'verify' de la clave pública
        public_key.verify(
            signature, # La firma a verificar
            data_hash, # El hash original
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False