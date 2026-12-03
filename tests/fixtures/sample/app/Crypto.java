import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

class Crypto {
    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        Signature sig = Signature.getInstance("SHA256withECDSA");
    }
}
