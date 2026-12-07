from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec
import paramiko

# rsa.generate_private_key(public_exponent=65537, key_size=1024)
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
shared = ec.ECDH()
host_key = paramiko.RSAKey.generate(2048)
kem = mlkem.MLKEM768PrivateKey.generate()
