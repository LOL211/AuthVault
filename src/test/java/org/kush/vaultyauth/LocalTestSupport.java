package org.kush.vaultyauth;

import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.UUID;

@ActiveProfiles("test")
public abstract class LocalTestSupport {
    protected static final KeyPair KEYS = createKeys();
    private static final Path KEY_DIRECTORY = createKeyDirectory();
    private static final Path PRIVATE_KEY = writeKey("private.pem", "PRIVATE KEY", KEYS.getPrivate().getEncoded());
    private static final Path PUBLIC_KEY = writeKey("public.pem", "PUBLIC KEY", KEYS.getPublic().getEncoded());
    private static final String DATABASE = "authvault_test_" + UUID.randomUUID().toString().replace("-", "");

    @DynamicPropertySource
    static void localProperties(DynamicPropertyRegistry registry) {
        registry.add("jwt.private.key", () -> PRIVATE_KEY.toUri().toString());
        registry.add("jwt.public.key", () -> PUBLIC_KEY.toUri().toString());
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:" + DATABASE + ";DB_CLOSE_DELAY=-1;MODE=PostgreSQL");
    }

    private static KeyPair createKeys() {
        try {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static Path createKeyDirectory() {
        try {
            Path directory = Files.createTempDirectory("authvault-test-keys-");
            directory.toFile().deleteOnExit();
            return directory;
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static Path writeKey(String fileName, String type, byte[] encoded) {
        try {
            Path path = KEY_DIRECTORY.resolve(fileName);
            String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);
            Files.writeString(path, "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n");
            path.toFile().deleteOnExit();
            return path;
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
