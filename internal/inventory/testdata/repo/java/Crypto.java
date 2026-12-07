import java.security.*;
import javax.crypto.*;

class Crypto {
    void run() throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
    }
}
