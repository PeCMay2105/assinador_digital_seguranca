import os
import hashlib
import base64
import secrets
from math import gcd

class RSASignatureSystem:
    
    @staticmethod
    def miller_rabin(n, k=40):
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False
        
        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2
        
        for _ in range(k):
            a = secrets.randbelow(n - 3) + 2
            x = pow(a, d, n)
            
            if x == 1 or x == n - 1:
                continue
            
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        
        return True
    
    @staticmethod
    def generate_prime(bits):
        while True:
            candidate = secrets.randbits(bits)
            candidate |= (1 << bits - 1) | 1 ## Garante que o número é ímpar e tem o tamanho correto a partir de um bitwise or
            
            if RSASignatureSystem.miller_rabin(candidate):
                return candidate
    
    @staticmethod
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd_val, x1, y1 = RSASignatureSystem.extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd_val, x, y
    
    @staticmethod
    def mod_inverse(e, phi):
        gcd_val, x, _ = RSASignatureSystem.extended_gcd(e, phi)
        if gcd_val != 1:
            raise ValueError("Inverso modular não existe")
        return x % phi
    
    @staticmethod
    def generate_keys(bits=1024):
        p = RSASignatureSystem.generate_prime(bits)
        q = RSASignatureSystem.generate_prime(bits)
        
        while p == q:
            q = RSASignatureSystem.generate_prime(bits)
        
        n = p * q
        phi = (p - 1) * (q - 1)
        
        e = 65537
        while gcd(e, phi) != 1:
            e = secrets.randbelow(phi - 2) + 2
        
        d = RSASignatureSystem.mod_inverse(e, phi)
        
        return {
            'public': (e, n),
            'private': (d, n),
            'p': p,
            'q': q
        }
    
    @staticmethod
    def mgf1(seed, length, hash_func=hashlib.sha256):
        hlen = hash_func().digest_size
        if length > (hlen << 32):
            raise ValueError("mask too long")
        
        T = b''
        counter = 0
        while len(T) < length:
            C = counter.to_bytes(4, byteorder='big')
            T += hash_func(seed + C).digest()
            counter += 1
        
        return T[:length]
    
    @staticmethod
    def oaep_encode(message, n, hash_func=hashlib.sha256):
        k = (n.bit_length() + 7) // 8
        mlen = len(message)
        hlen = hash_func().digest_size
        
        if mlen > k - 2 * hlen - 2:
            raise ValueError("Mensagem muito longa")
        
        lhash = hash_func(b'').digest()
        ps = b'\x00' * (k - mlen - 2 * hlen - 2)
        db = lhash + ps + b'\x01' + message
        
        seed = secrets.token_bytes(hlen)
        db_mask = RSASignatureSystem.mgf1(seed, k - hlen - 1, hash_func)
        masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
        
        seed_mask = RSASignatureSystem.mgf1(masked_db, hlen, hash_func)
        masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
        
        em = b'\x00' + masked_seed + masked_db
        return em
    
    @staticmethod
    def oaep_decode(encoded_message, n, hash_func=hashlib.sha256):
        k = (n.bit_length() + 7) // 8
        hlen = hash_func().digest_size
        
        if len(encoded_message) != k or k < 2 * hlen + 2:
            raise ValueError("Decifração falhou")
        
        y = encoded_message[0]
        masked_seed = encoded_message[1:hlen + 1]
        masked_db = encoded_message[hlen + 1:]
        
        seed_mask = RSASignatureSystem.mgf1(masked_db, hlen, hash_func)
        seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))
        
        db_mask = RSASignatureSystem.mgf1(seed, k - hlen - 1, hash_func)
        db = bytes(a ^ b for a, b in zip(masked_db, db_mask))
        
        lhash = hash_func(b'').digest()
        lhash_prime = db[:hlen]
        
        if lhash != lhash_prime:
            raise ValueError("Decifração falhou")
        
        i = hlen
        while i < len(db) and db[i] == 0:
            i += 1
        
        if i >= len(db) or db[i] != 1:
            raise ValueError("Decifração falhou")
        
        return db[i + 1:]
    
    @staticmethod
    def rsa_encrypt(message, public_key):
        e, n = public_key
        m = int.from_bytes(message, byteorder='big')
        if m >= n:
            raise ValueError("Mensagem muito longa para a chave")
        c = pow(m, e, n)
        k = (n.bit_length() + 7) // 8
        return c.to_bytes(k, byteorder='big')
    
    @staticmethod
    def rsa_decrypt(ciphertext, private_key):
        d, n = private_key
        c = int.from_bytes(ciphertext, byteorder='big')
        m = pow(c, d, n)
        k = (n.bit_length() + 7) // 8
        return m.to_bytes(k, byteorder='big')
    
    @staticmethod
    def encrypt_with_oaep(message, public_key):
        _, n = public_key
        encoded = RSASignatureSystem.oaep_encode(message, n)
        return RSASignatureSystem.rsa_encrypt(encoded, public_key)
    
    @staticmethod
    def decrypt_with_oaep(ciphertext, private_key):
        _, n = private_key
        decrypted = RSASignatureSystem.rsa_decrypt(ciphertext, private_key)
        return RSASignatureSystem.oaep_decode(decrypted, n)
    
    @staticmethod
    def sha3_hash(data):
        return hashlib.sha3_256(data).digest()
    
    @staticmethod
    def sign_message(message_data, private_key):
        msg_hash = RSASignatureSystem.sha3_hash(message_data)
        signature = RSASignatureSystem.rsa_encrypt(msg_hash, private_key)
        return signature
    
    @staticmethod
    def verify_signature(message_data, signature, public_key):
        try:
            decrypted_hash = RSASignatureSystem.rsa_decrypt(signature, public_key)
            computed_hash = RSASignatureSystem.sha3_hash(message_data)
            
            d_hash_clean = decrypted_hash.lstrip(b'\x00')
            c_hash_clean = computed_hash.lstrip(b'\x00')
            
            return d_hash_clean == c_hash_clean
        except Exception:
            return False
    
    @staticmethod
    def format_signed_document(message, signature, public_key):
        e, n = public_key
        
        document = {
            'message': base64.b64encode(message).decode('utf-8'),
            'signature': base64.b64encode(signature).decode('utf-8'),
            'public_key_e': str(e),
            'public_key_n': str(n)
        }
        
        formatted = "-----BEGIN SIGNED MESSAGE-----\n"
        formatted += f"Message: {document['message']}\n"
        formatted += f"Signature: {document['signature']}\n"
        formatted += f"PublicKey-E: {document['public_key_e']}\n"
        formatted += f"PublicKey-N: {document['public_key_n']}\n"
        formatted += "-----END SIGNED MESSAGE-----\n"
        
        return formatted
    
    @staticmethod
    def parse_signed_document(formatted_doc):
        lines = formatted_doc.strip().split('\n')
        
        document = {}
        for line in lines:
            if line.startswith('Message:'):
                document['message'] = base64.b64decode(line.split('Message: ')[1])
            elif line.startswith('Signature:'):
                document['signature'] = base64.b64decode(line.split('Signature: ')[1])
            elif line.startswith('PublicKey-E:'):
                document['public_key_e'] = int(line.split('PublicKey-E: ')[1])
            elif line.startswith('PublicKey-N:'):
                document['public_key_n'] = int(line.split('PublicKey-N: ')[1])
        
        return document


def main():
    print("=== Sistema de Assinatura Digital RSA ===\n")
    
    print("1. Gerando chaves RSA (1024 bits)...")
    keys = RSASignatureSystem.generate_keys(1024)
    public_key = keys['public']
    private_key = keys['private']
    print(f"   Chave pública (e, n): e={public_key[0]}")
    print(f"   Módulo n tem {public_key[1].bit_length()} bits\n")
    
    print("2. Mensagem a ser assinada:")
    message = b"Este eh um documento importante que precisa ser assinado digitalmente."
    print(f"   {message.decode('utf-8')}\n")
    
    print("3. Calculando hash SHA-3 da mensagem...")
    msg_hash = RSASignatureSystem.sha3_hash(message)
    print(f"   Hash (hex): {msg_hash.hex()[:64]}...\n")
    
    print("4. Assinando a mensagem...")
    signature = RSASignatureSystem.sign_message(message, private_key)
    print(f"   Assinatura gerada ({len(signature)} bytes)\n")
    
    print("5. Formatando documento assinado (BASE64)...")
    signed_doc = RSASignatureSystem.format_signed_document(message, signature, public_key)
    print(signed_doc)
    
    print("6. Verificando a assinatura...")
    parsed_doc = RSASignatureSystem.parse_signed_document(signed_doc)
    verification_key = (parsed_doc['public_key_e'], parsed_doc['public_key_n'])
    
    is_valid = RSASignatureSystem.verify_signature(
        parsed_doc['message'],
        parsed_doc['signature'],
        verification_key
    )
    
    if is_valid:
        print("   ✓ ASSINATURA VÁLIDA - Documento autêntico\n")
    else:
        print("   ✗ ASSINATURA INVÁLIDA - Documento pode ter sido alterado\n")
    
    print("7. Testando com mensagem alterada...")
    tampered_message = b"Este eh um documento ALTERADO que precisa ser assinado digitalmente."
    is_valid_tampered = RSASignatureSystem.verify_signature(
        tampered_message,
        parsed_doc['signature'],
        verification_key
    )
    
    if is_valid_tampered:
        print("   ✓ ASSINATURA VÁLIDA\n")
    else:
        print("   ✗ ASSINATURA INVÁLIDA - Como esperado!\n")
    
    print("8. Testando cifração/decifração com OAEP...")
    test_message = b"Mensagem secreta para teste de OAEP"
    encrypted = RSASignatureSystem.encrypt_with_oaep(test_message, public_key)
    decrypted = RSASignatureSystem.decrypt_with_oaep(encrypted, private_key)
    
    if test_message == decrypted:
        print("   ✓ OAEP funcionando corretamente\n")
    else:
        print("   ✗ Erro no OAEP\n")
    
    print("=== Demonstração concluída ===")


if __name__ == "__main__":
    main()