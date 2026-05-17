import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class KeyForgeV11 {

    private static final String FILE = "vault.kf";
    private static final String SALT_FILE = "salt.kf";
    private static SecretKey secretKey;

    public static void main(String[] args) throws Exception {
        Scanner sc = new Scanner(System.in);

        System.out.println("🔐 KEYFORGE PASSWORD MANAGER v1.1");

        byte[] salt = loadOrCreateSalt();

        System.out.print("Master password: ");
        String master = sc.nextLine();
        secretKey = deriveKey(master, salt);

        while (true) {
            System.out.println("\n--- MENU ---");
            System.out.println("1. Add password");
            System.out.println("2. View passwords");
            System.out.println("3. Delete entry");
            System.out.println("4. Search");
            System.out.println("5. Update entry");
            System.out.println("6. Exit");
            System.out.print("> ");

            switch (sc.nextLine().trim()) {
                case "1" -> addEntry(sc);
                case "2" -> viewEntries();
                case "3" -> deleteEntry(sc);
                case "4" -> search(sc);
                case "5" -> updateEntry(sc);
                case "6" -> {
                    System.out.println("Bye 👋");
                    secretKey = null;
                    return;
                }
                default -> System.out.println("Invalid option");
            }
        }
    }

    // ---------------- ADD ----------------
    private static void addEntry(Scanner sc) throws Exception {
        System.out.print("Service: ");
        String service = sc.nextLine();

        System.out.print("Username: ");
        String user = sc.nextLine();

        System.out.print("Password: ");
        String pass = sc.nextLine();

        String id = UUID.randomUUID().toString().substring(0, 8);
        String entry = id + "|" + service + "|" + user + "|" + pass;

        List<String> data = loadVault();
        data.add(encrypt(entry));
        saveVault(data);

        System.out.println("✅ Saved with ID: " + id);
    }

    // ---------------- VIEW ----------------
    private static void viewEntries() throws Exception {
        List<String> data = loadVault();

        if (data.isEmpty()) {
            System.out.println("Vault empty");
            return;
        }

        System.out.println("\n🔓 VAULT CONTENT:");

        int i = 1;
        for (String enc : data) {
            try {
                String dec = decrypt(enc);
                String[] p = dec.split("\\|");

                if (p.length != 4) {
                    System.out.println(i++ + ". [CORRUPTED]");
                } else {
                    System.out.println(i++ + ". ID: " + p[0]
                            + " | Service: " + p[1]
                            + " | User: " + p[2]
                            + " | Pass: " + p[3]);
                }

            } catch (Exception e) {
                System.out.println(i++ + ". [DECRYPT FAILED]");
            }
        }
    }

    // ---------------- DELETE ----------------
    private static void deleteEntry(Scanner sc) throws Exception {
        List<String> data = loadVault();

        if (data.isEmpty()) {
            System.out.println("Nothing to delete");
            return;
        }

        viewEntries();

        System.out.print("\nIndex to delete: ");
        try {
            int idx = Integer.parseInt(sc.nextLine()) - 1;

            if (idx >= 0 && idx < data.size()) {
                data.remove(idx);
                saveVault(data);
                System.out.println("🗑 Deleted");
            } else {
                System.out.println("Invalid index");
            }
        } catch (NumberFormatException e) {
            System.out.println("Invalid number");
        }
    }

    // ---------------- SEARCH ----------------
    private static void search(Scanner sc) throws Exception {
        System.out.print("Search term: ");
        String q = sc.nextLine().toLowerCase();

        List<String> data = loadVault();
        int i = 1;

        for (String enc : data) {
            try {
                String dec = decrypt(enc);
                String[] p = dec.split("\\|");

                if (p.length == 4 &&
                        (p[1].toLowerCase().contains(q) || p[2].toLowerCase().contains(q))) {

                    System.out.println(i + ". ID: " + p[0] +
                            " | Service: " + p[1] +
                            " | User: " + p[2]);
                }
            } catch (Exception ignored) {}
            i++;
        }
    }

    // ---------------- UPDATE ----------------
    private static void updateEntry(Scanner sc) throws Exception {
        List<String> data = loadVault();

        viewEntries();

        System.out.print("\nIndex to update: ");
        int idx = Integer.parseInt(sc.nextLine()) - 1;

        if (idx < 0 || idx >= data.size()) {
            System.out.println("Invalid index");
            return;
        }

        System.out.print("New service: ");
        String service = sc.nextLine();

        System.out.print("New username: ");
        String user = sc.nextLine();

        System.out.print("New password: ");
        String pass = sc.nextLine();

        String old = decrypt(data.get(idx));
        String id = old.split("\\|")[0];

        String updated = id + "|" + service + "|" + user + "|" + pass;

        data.set(idx, encrypt(updated));
        saveVault(data);

        System.out.println("✏ Updated");
    }

    // ---------------- STORAGE ----------------
    private static List<String> loadVault() throws IOException {
        Path p = Path.of(FILE);
        if (!Files.exists(p)) return new ArrayList<>();
        return Files.readAllLines(p, StandardCharsets.UTF_8);
    }

    private static void saveVault(List<String> data) throws IOException {
        Files.write(Path.of(FILE), data, StandardCharsets.UTF_8);
    }

    // ---------------- SALT ----------------
    private static byte[] loadOrCreateSalt() throws IOException {
        Path p = Path.of(SALT_FILE);

        if (Files.exists(p)) {
            return Files.readAllBytes(p);
        }

        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);

        Files.write(p, salt);
        return salt;
    }

    // ---------------- CRYPTO ----------------
    private static SecretKey deriveKey(String password, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65536, 256);

        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static String encrypt(String data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");

        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        cipher.init(Cipher.ENCRYPT_MODE, secretKey, new IvParameterSpec(iv));

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));

        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    private static String decrypt(String data) throws Exception {
        byte[] combined = Base64.getDecoder().decode(data);

        byte[] iv = Arrays.copyOfRange(combined, 0, 16);
        byte[] enc = Arrays.copyOfRange(combined, 16, combined.length);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(iv));

        return new String(cipher.doFinal(enc), StandardCharsets.UTF_8);
    }
}