from flask import Flask, request
from flask_cors import CORS
from user import User
from session import Session
import json
import os
import base64
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from typing import List

USER_DATA_LOCATION = "data/users.json"
SESSION_DATA_LOCATION = "data/sessions.json"
CLIENT_KEY = os.getenv("CLIENT_KEY")


app = Flask(__name__)
CORS(app)

#==================================
#     Request decryption
#==================================
def evp_kdf(password: bytes, salt: bytes, key_len: int = 32, iv_len: int = 16):
    derived = b""
    block = b""
    while len(derived) < key_len + iv_len:
        block = hashlib.md5(block + password + salt).digest()
        derived += block
    return derived[:key_len], derived[key_len:key_len + iv_len]

def decrypt_body(ciphertext_b64: str, passphrase: str) -> str:
    raw = base64.b64decode(ciphertext_b64)
    if not raw.startswith(b"Salted__"):
        raise ValueError("Missing 'Salted__' header")
    
    salt = raw[8:16]
    ciphertext = raw[16:]
    key, iv = evp_kdf(passphrase.encode("utf-8"), salt)
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return plaintext.decode("utf-8")



#==================================
#     Account registration
#==================================
@app.route("/register", methods=["POST"])
def register():
    encrypted_body = request.get_data(as_text=True)

    if encrypted_body is None:
        return "No request body specified", 400

    if CLIENT_KEY is None:
        return "CLIENT_KEY is None", 500
    raw_body = decrypt_body(encrypted_body, CLIENT_KEY)
    body = json.loads(raw_body)

    if "username" not in body or "password" not in body:
        return "Invalid fields", 400

    password_hash = hashlib.sha256(body["password"].encode("utf-8")).hexdigest()

    with open(USER_DATA_LOCATION, "r") as f:
        users : List[User]= json.load(f)

    user = User(body["username"], password_hash)
    users.append(user)

    with open(USER_DATA_LOCATION, "w") as f:
        json.dump(users, f, indent=4)

    return generateSessionToken(user, body["device_id"]), 200

        
#==================================
#     Account authentication
#==================================
@app.route("/authenticate", methods=["POST"])
def authenticate():
    encrypted_body = request.get_data(as_text=True)

    if encrypted_body is None:
        return "No request body specified", 400

    if CLIENT_KEY is None:
        return "CLIENT_KEY is None", 500
    raw_body = decrypt_body(encrypted_body, CLIENT_KEY)
    body = json.loads(raw_body)

    if "username" not in body or "password" not in body:
        return "Invalid fields", 400

    password_hash = hashlib.sha256(body["password"].encode("utf-8")).hexdigest()

    with open(USER_DATA_LOCATION, "r") as f:
        users :List[User]= json.load(f)

    matching_users = [user for user in users if user.username == body["username"]]
    if (len(matching_users) != 1):
        return "Account not found", 404

    user = matching_users[0]
    if (password_hash != user.password):
        return "Authentication failure", 503

    return generateSessionToken(user, body["device_id"]), 200

#==================================
#     Session tokens
#==================================
def generateSessionToken(user : User, device_id : str):
    with open(SESSION_DATA_LOCATION, "r") as f:
        sessions : List[Session] = json.load(f)

    sessions = [session for session in sessions if session.device_id != device_id]
    new_session = Session(device_id, user.username)
    sessions.append(new_session)
    
    with open(SESSION_DATA_LOCATION, "w") as f:
        json.dump(sessions, f, indent= 4)

    return new_session.token

@app.route("/validate_session", methods=["POST"])
def validate_session():
    body = request.get_json(silent=True)
    if (body is None):
        return "No data", 400

    with open(SESSION_DATA_LOCATION, "r") as f:
        sessions : List[Session] = json.load(f)

    for session in sessions:
        if (session.user != body["username"]):
            continue
        if (session.device_id != body["device_id"]):
            continue
        if (session.token != body["session_token"]):
            continue

        return "Success", 200
    return "Session not found", 404

if __name__ == "__main__":
    app.run("0.0.0.0", debug=True)


