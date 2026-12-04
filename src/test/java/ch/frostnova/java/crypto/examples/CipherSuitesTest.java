package ch.frostnova.java.crypto.examples;

import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Test for cipher suites
 *
 * @author pwalser
 * @since 13.04.2018
 */
public class CipherSuitesTest {

    /**
     * Modern AEAD cipher suites with forward secrecy.
     * TLS 1.3 suite names do not encode key exchange or authentication.
     */
    private static final Pattern RECOMMENDED_CIPHER_SUITES = Pattern.compile(
            "TLS_(?:" +
                    "AES_(?:128|256)_(?:GCM|CCM(?:_8)?)_SHA(?:256|384)" +
                    "|CHACHA20_POLY1305_SHA256" +
                    "|(?:ECDHE|DHE)_(?:ECDSA|RSA)_WITH_" +
                    "(?:AES_(?:128|256)_GCM_SHA(?:256|384)|AES_(?:128|256)_CCM(?:_8)?|CHACHA20_POLY1305_SHA256)" +
                    ")");

    /**
     * Post-quantum hybrid groups, e.g. X25519MLKEM768 or SecP256r1MLKEM768.
     */
    private static final Pattern POST_QUANTUM_GROUP = Pattern.compile("MLKEM", Pattern.CASE_INSENSITIVE);

    @Test
    public void listSupportedCipherSuites() throws Exception {
        var context = SSLContext.getDefault();
        var socketFactory = context.getSocketFactory();

        System.out.println("# Supported cipher suites:");
        Arrays.stream(socketFactory.getSupportedCipherSuites()).sorted().forEach(System.out::println);
    }

    @Test
    public void listDefaultCipherSuites() throws Exception {
        var context = SSLContext.getDefault();
        var socketFactory = context.getSocketFactory();

        System.out.println("# Default cipher suites:");
        Arrays.stream(socketFactory.getDefaultCipherSuites()).sorted().forEach(System.out::println);
    }

    @Test
    public void recommendedCipherSuites() throws Exception {

        var recommended = RECOMMENDED_CIPHER_SUITES.asMatchPredicate();

        var context = SSLContext.getDefault();
        var socketFactory = context.getSocketFactory();
        var defaultCipherSuites = socketFactory.getDefaultCipherSuites();

        System.out.println("# Recommended cipher suites (AEAD, forward secrecy):");
        Arrays.stream(defaultCipherSuites).filter(recommended).sorted().forEach(System.out::println);

        System.out.println("# Not recommended:");
        Arrays.stream(defaultCipherSuites).filter(recommended.negate()).sorted().forEach(System.out::println);
    }

    @Test
    public void postQuantumKeyExchangeGroups() throws Exception {

        var context = SSLContext.getDefault();
        var defaultGroups = context.getDefaultSSLParameters().getNamedGroups();

        System.out.println("# Default key exchange groups:");
        Arrays.stream(defaultGroups).forEach(System.out::println);

        System.out.println("# Post-quantum hybrid groups:");
        Arrays.stream(defaultGroups).filter(POST_QUANTUM_GROUP.asPredicate()).forEach(System.out::println);
    }
}
