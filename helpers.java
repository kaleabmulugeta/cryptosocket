package crypto_socket;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class helpers {
        public static byte[] deriveAESKey(BigInteger sharedSecret) throws Exception {

                byte[] inputKey = sharedSecret.toByteArray();

                // HKDF Extract
                byte[] salt = new byte[32];
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(salt, "HmacSHA256"));

                byte[] pseudoRandomKey = mac.doFinal(inputKey);

                // HKDF Expand
                mac.init(new SecretKeySpec(pseudoRandomKey, "HmacSHA256"));

                byte[] info = "AES-128-GCM".getBytes(StandardCharsets.UTF_8);

                mac.update(info);
                mac.update((byte) 1);

                byte[] output = mac.doFinal();

                return Arrays.copyOf(output, 16);
        }

        public static String encrypt(String message, String key) throws Exception {
                byte[] keyBytes = deriveAESKey(new BigInteger(key));
                SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");

                byte[] iv = new byte[12];
                new SecureRandom().nextBytes(iv);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, secretKey,
                                new GCMParameterSpec(128, iv));

                byte[] encrypted = cipher.doFinal(
                                message.getBytes(StandardCharsets.UTF_8));

                byte[] combined = new byte[iv.length + encrypted.length];

                System.arraycopy(iv, 0, combined, 0, iv.length);
                System.arraycopy(encrypted, 0, combined, iv.length,
                                encrypted.length);

                return Base64.getEncoder().encodeToString(combined);
        }

        public static String decrypt(String encryptedMessage, String key)
                        throws Exception {

                byte[] keyBytes = deriveAESKey(new BigInteger(key));
                SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");

                byte[] combined = Base64.getDecoder().decode(encryptedMessage);

                if (combined.length < 28) {
                        throw new IllegalArgumentException("Invalid encrypted message");
                }

                byte[] iv = Arrays.copyOfRange(combined, 0, 12);

                byte[] encrypted = Arrays.copyOfRange(
                                combined, 12, combined.length);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

                cipher.init(Cipher.DECRYPT_MODE, secretKey,
                                new GCMParameterSpec(128, iv));

                byte[] decrypted = cipher.doFinal(encrypted);

                return new String(decrypted, StandardCharsets.UTF_8);
        }
}
