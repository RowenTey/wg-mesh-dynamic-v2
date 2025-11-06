import os
import base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

def genkeys():
    # private key
    private_key = X25519PrivateKey.generate()
    privkey = private_key.private_bytes(  
        encoding=serialization.Encoding.Raw,  
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )

    # public key
    pubkey = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, 
        format=serialization.PublicFormat.Raw)
    
    return {
        "private_key": base64.b64encode(privkey).decode('utf8').strip(), 
        "public_key": base64.b64encode(pubkey).decode('utf8').strip()
    }

def preshared():
    # Generate a 32-byte random key
    psk_bytes = os.urandom(32)

    # Encode the key in base64
    return base64.b64encode(psk_bytes).decode('utf-8')
    
