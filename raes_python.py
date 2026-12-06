import ctypes
import os
import secrets
import time

LIB_PATH = os.path.join(os.path.dirname(__file__), "libraes.so")

if not os.path.exists(LIB_PATH):
    raise FileNotFoundError(f"libraes.so tapılmadı. 'make' əmrini icra edin.")

raes_lib = ctypes.CDLL(LIB_PATH)

# Function Signatures
raes_lib.raes_generate_key.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_ubyte)]
raes_lib.raes_generate_key.restype = None

raes_lib.raes_encrypt.argtypes = [
    ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte),
    ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte)
]
raes_lib.raes_encrypt.restype = ctypes.c_int

raes_lib.raes_decrypt.argtypes = [
    ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte),
    ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte)
]
raes_lib.raes_decrypt.restype = ctypes.c_int

class RAESCipher:
    def __init__(self, seed=None):
        self.key_size = 32
        self.iv_size = 12
        self.tag_size = 16
        self.key = (ctypes.c_ubyte * self.key_size)()
        
        if seed is None:
            seed = int(time.time() * 1000000)
        
        raes_lib.raes_generate_key(ctypes.c_uint64(seed), self.key)

    def encrypt(self, text):
        if isinstance(text, str): text = text.encode('utf-8')
        p_data = (ctypes.c_ubyte * len(text))(*text)
        iv_bytes = secrets.token_bytes(self.iv_size)
        iv_data = (ctypes.c_ubyte * self.iv_size)(*iv_bytes)
        ct_data = (ctypes.c_ubyte * len(text))()
        tag_data = (ctypes.c_ubyte * self.tag_size)()
        
        res = raes_lib.raes_encrypt(p_data, len(text), self.key, iv_data, ct_data, tag_data)
        if res < 0: raise Exception("Encryption failed")
        return bytes(ct_data), iv_bytes, bytes(tag_data)

    def decrypt(self, ct, iv, tag):
        ct_data = (ctypes.c_ubyte * len(ct))(*ct)
        iv_data = (ctypes.c_ubyte * self.iv_size)(*iv)
        tag_data = (ctypes.c_ubyte * self.tag_size)(*tag)
        pt_data = (ctypes.c_ubyte * len(ct))()
        
        res = raes_lib.raes_decrypt(ct_data, len(ct), self.key, iv_data, tag_data, pt_data)
        if res < 0: raise Exception("Decryption failed: Invalid Tag or Key")
        return bytes(pt_data[:res]).decode('utf-8')

if __name__ == "__main__":
    print("=== RAES-256 Python Test ===")
    cipher = RAESCipher(seed=999999)
    msg = "Bu mesaj Python ile son versiyanin uzerinde sinanir."
    
    ct, iv, tag = cipher.encrypt(msg)
    print(f"Şifrəli: {ct.hex()[:32]}...")
    
    try:
        dec = cipher.decrypt(ct, iv, tag)
        print(f"Açıldı: {dec}")
        print("✅ Python İnteqrasiyası Uğurludur!")
    except Exception as e:
        print(f"❌ Xəta: {e}")
