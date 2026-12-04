package ch.frostnova.java.crypto.examples;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;

/**
 * Crypto utility functions
 *
 * @author pwalser
 * @since 23.05.2019
 */
public final class CryptoUtil {

    public static final String AES_CTR_NO_PADDING = "AES/CTR/NoPadding";
    public static final String AES_GCM_NO_PADDING = "AES/GCM/NoPadding";

    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;

    private static final SecureRandom RANDOM = new SecureRandom();

    private CryptoUtil() {

    }

    /**
     * Symmetric encryption.
     *
     * @param secretKey secret key, required
     * @param message   message, required
     * @return encrypted data
     * @throws GeneralSecurityException ex
     */
    public static byte[] encrypt(SecretKey secretKey, byte[] message) throws GeneralSecurityException {

        var iv = new byte[16];
        RANDOM.nextBytes(iv);
        var cipher = Cipher.getInstance(AES_CTR_NO_PADDING);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, new IvParameterSpec(iv));

        var encrypted = cipher.doFinal(message);

        return frame(iv, encrypted);
    }

    /**
     * Authenticated symmetric encryption using AES-GCM.
     *
     * @param secretKey secret key, required
     * @param message   message, required
     * @return encrypted data, including IV and GCM tag
     * @throws GeneralSecurityException ex
     */
    public static byte[] encryptGcm(SecretKey secretKey, byte[] message) throws GeneralSecurityException {

        var iv = new byte[GCM_IV_LENGTH];
        RANDOM.nextBytes(iv);
        var cipher = Cipher.getInstance(AES_GCM_NO_PADDING);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, iv));

        return frame(iv, cipher.doFinal(message));
    }

    /**
     * Authenticated symmetric decryption using AES-GCM.
     *
     * @param secretKey secret key, required
     * @param encrypted encrypted data, required
     * @return decrypted message
     * @throws GeneralSecurityException ex
     */
    public static byte[] decryptGcm(SecretKey secretKey, byte[] encrypted) throws GeneralSecurityException {

        var byteBuffer = ByteBuffer.wrap(encrypted);
        var ivLength = byteBuffer.getInt();
        var iv = new byte[ivLength];
        byteBuffer.get(iv);
        var cipherText = new byte[byteBuffer.remaining()];
        byteBuffer.get(cipherText);

        var cipher = Cipher.getInstance(AES_GCM_NO_PADDING);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(cipherText);
    }

    /**
     * Symmetric decryption.
     *
     * @param secretKey secret key, required
     * @param encrypted encrypted data, required
     * @return decrypted message
     * @throws GeneralSecurityException ex
     */
    public static byte[] decrypt(SecretKey secretKey, byte[] encrypted) throws GeneralSecurityException {

        var byteBuffer = ByteBuffer.wrap(encrypted);
        var ivLength = byteBuffer.getInt();
        var iv = new byte[ivLength];
        byteBuffer.get(iv);
        var cipherText = new byte[byteBuffer.remaining()];
        byteBuffer.get(cipherText);

        var cipher = Cipher.getInstance(AES_CTR_NO_PADDING);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(iv));
        return cipher.doFinal(cipherText);
    }

    /**
     * Password-based encryption
     *
     * @param password   password, required
     * @param salt       salt, required
     * @param iterations number of iterations, required, must be positive
     * @param message    message to encrypt, required
     * @return encrypted message
     * @throws GeneralSecurityException ex
     */
    public static byte[] encrypt(String password, byte[] salt, int iterations, byte[] message) throws GeneralSecurityException {

        var iv = new byte[16];
        RANDOM.nextBytes(iv);

        var ivParamSpec = new IvParameterSpec(iv);
        var pbeParamSpec = new PBEParameterSpec(salt, iterations, ivParamSpec);
        var keySpec = new PBEKeySpec(password.toCharArray());
        try {
            var kf = SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_256");
            var secretKey = kf.generateSecret(keySpec);

            var cipher = Cipher.getInstance(secretKey.getAlgorithm());
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, pbeParamSpec);
            var encrypted = cipher.doFinal(message);

            return frame(iv, encrypted);
        } finally {
            keySpec.clearPassword();
        }
    }

    /**
     * Password-based decryption
     *
     * @param password   password, required
     * @param salt       salt, required
     * @param iterations number of iterations, required, must be positive
     * @param encrypted  encrypted message, required
     * @return decrypted message
     * @throws GeneralSecurityException ex
     */
    public static byte[] decrypt(String password, byte[] salt, int iterations, byte[] encrypted) throws GeneralSecurityException {

        var byteBuffer = ByteBuffer.wrap(encrypted);
        var ivLength = byteBuffer.getInt();
        var iv = new byte[ivLength];
        byteBuffer.get(iv);
        var cipherText = new byte[byteBuffer.remaining()];
        byteBuffer.get(cipherText);
        var ivParamSpec = new IvParameterSpec(iv);
        var pbeParamSpec = new PBEParameterSpec(salt, iterations, ivParamSpec);
        var keySpec = new PBEKeySpec(password.toCharArray());
        try {
            var kf = SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_256");
            var secretKey = kf.generateSecret(keySpec);

            var cipher = Cipher.getInstance(secretKey.getAlgorithm());
            cipher.init(Cipher.DECRYPT_MODE, secretKey, pbeParamSpec);
            return cipher.doFinal(cipherText);
        } finally {
            keySpec.clearPassword();
        }
    }

    private static byte[] frame(byte[] iv, byte[] encrypted) {
        var byteBuffer = ByteBuffer.allocate(4 + iv.length + encrypted.length);
        byteBuffer.putInt(iv.length);
        byteBuffer.put(iv);
        byteBuffer.put(encrypted);
        return byteBuffer.array();
    }

    /**
     * Sign data using private key.
     *
     * @param privateKey    private key, required
     * @param signatureSpec signature spec to use, required
     * @param data          data to sign, required
     * @return signature
     * @throws GeneralSecurityException ex
     */
    public static byte[] sign(PrivateKey privateKey, String signatureSpec, byte[] data) throws GeneralSecurityException {
        var signature = Signature.getInstance(signatureSpec);
        signature.initSign(privateKey);
        signature.update(data);
        return signature.sign();
    }

    /**
     * Verify a signature using public key.
     *
     * @param publicKey      public key, required
     * @param signatureSpec  signature spec used for signing, required
     * @param data           data that was signed, required
     * @param signatureBytes signature
     * @return true if verified, false if not.
     * @throws GeneralSecurityException ex
     */
    public static boolean verify(PublicKey publicKey, String signatureSpec, byte[] data, byte[] signatureBytes) throws GeneralSecurityException {
        var signature = Signature.getInstance(signatureSpec);
        signature.initVerify(publicKey);
        signature.update(data);
        return signature.verify(signatureBytes);
    }
}
