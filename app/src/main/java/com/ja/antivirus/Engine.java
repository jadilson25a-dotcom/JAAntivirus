package com.ja.antivirus;

import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/** Motor do antivírus: assinaturas (hash/bytes) + heurística de arquivos, APKs e apps instalados. */
public class Engine {

    public static final String EICAR =
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    static final String EICAR_SHA =
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    public static final String DEFAULT_FEED = "https://bazaar.abuse.ch/export/txt/sha256/recent/";

    public static final int SUSPECT = 40;
    public static final int MALICIOUS = 70;

    public interface Progress { void update(int n, String what); }
    public interface Found { void found(Det d); }
    interface Visitor { void file(File f); }

    // permissão -> {pontos, descrição}. Ordenado do mais grave para o menos grave.
    static final String[][] PERMS = {
            {"BIND_ACCESSIBILITY_SERVICE", "25", "servico de acessibilidade (usado por trojans bancarios)"},
            {"BIND_DEVICE_ADMIN", "15", "administrador do dispositivo"},
            {"SEND_SMS", "15", "enviar SMS"},
            {"READ_SMS", "12", "ler SMS"},
            {"SYSTEM_ALERT_WINDOW", "10", "desenhar sobre outros apps (overlay)"},
            {"REQUEST_INSTALL_PACKAGES", "10", "instalar outros apps"},
            {"RECEIVE_SMS", "8", "interceptar SMS"},
            {"READ_CALL_LOG", "6", "ler registro de chamadas"},
            {"RECORD_AUDIO", "4", "gravar audio"},
            {"READ_CONTACTS", "4", "ler contatos"},
            {"QUERY_ALL_PACKAGES", "3", "listar todos os apps"},
            {"RECEIVE_BOOT_COMPLETED", "2", "iniciar com o celular"},
    };

    static final Set<String> STORES = new HashSet<>(Arrays.asList(
            "com.android.vending", "com.sec.android.app.samsungapps", "com.huawei.appmarket",
            "com.xiaomi.mipicks", "com.amazon.venezia", "com.heytap.market", "com.vivo.appstore",
            "com.google.android.packageinstaller.store"));

    static final Set<String> MEDIA = new HashSet<>(Arrays.asList(
            "jpg", "jpeg", "png", "gif", "webp", "heic", "mp3", "m4a", "ogg", "wav", "flac",
            "mp4", "mkv", "avi", "mov", "3gp", "webm", "opus", "aac"));

    // extensões que não deveriam ser APK (disfarce)
    static final Set<String> DISGUISE = new HashSet<>(Arrays.asList(
            "jpg", "jpeg", "png", "pdf", "txt", "doc", "docx", "mp3", "mp4", "bin", "dat", "zip"));

    static final Pattern DOUBLE_EXT = Pattern.compile(
            "\\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar)\\s*\\.(apk|exe|scr|bat|cmd|com|pif|vbs|js|hta|lnk|sh)$",
            Pattern.CASE_INSENSITIVE);

    private static Set<String> HASHES;

    // ------------------------------------------------------------------ assinaturas

    public static synchronized Set<String> hashes(Context c) {
        if (HASHES == null) {
            Set<String> s = new HashSet<>();
            s.add(EICAR_SHA);
            File f = new File(c.getFilesDir(), "assinaturas.txt");
            if (f.exists()) {
                try (BufferedReader r = new BufferedReader(new FileReader(f))) {
                    String l;
                    while ((l = r.readLine()) != null) {
                        l = l.trim().toLowerCase(Locale.ROOT);
                        if (l.length() == 64) s.add(l);
                    }
                } catch (IOException ignored) {
                }
            }
            HASHES = s;
        }
        return HASHES;
    }

    public static synchronized void reloadHashes() {
        HASHES = null;
    }

    /** Baixa uma lista de hashes SHA-256 (um por linha / CSV / ZIP). Retorna quantos foram adicionados. */
    public static int downloadSignatures(Context c, String url, String key) throws Exception {
        HttpURLConnection con = (HttpURLConnection) new URL(url).openConnection();
        con.setConnectTimeout(20000);
        con.setReadTimeout(60000);
        con.setRequestProperty("User-Agent", "JAAntivirus/1.0");
        if (key != null && !key.trim().isEmpty()) con.setRequestProperty("Auth-Key", key.trim());
        byte[] raw;
        try (InputStream in = con.getInputStream(); ByteArrayOutputStream bo = new ByteArrayOutputStream()) {
            byte[] b = new byte[16384];
            int n;
            while ((n = in.read(b)) > 0) bo.write(b, 0, n);
            raw = bo.toByteArray();
        }
        String text;
        if (raw.length > 2 && raw[0] == 'P' && raw[1] == 'K') {
            StringBuilder sb = new StringBuilder();
            try (ZipInputStream zi = new ZipInputStream(new ByteArrayInputStream(raw))) {
                while (zi.getNextEntry() != null) {
                    ByteArrayOutputStream bo = new ByteArrayOutputStream();
                    byte[] b = new byte[16384];
                    int n;
                    while ((n = zi.read(b)) > 0) bo.write(b, 0, n);
                    sb.append(new String(bo.toByteArray(), StandardCharsets.UTF_8)).append('\n');
                }
            }
            text = sb.toString();
        } else {
            text = new String(raw, StandardCharsets.UTF_8);
        }
        Set<String> all = new HashSet<>(hashes(c));
        int before = all.size();
        for (String line : text.split("\\r?\\n")) {
            line = line.trim().replace("\"", "").toLowerCase(Locale.ROOT);
            if (line.isEmpty() || line.startsWith("#")) continue;
            String h = line.split(",")[0].trim();
            if (h.matches("[0-9a-f]{64}")) all.add(h);
        }
        int added = all.size() - before;
        all.remove(EICAR_SHA);
        File f = new File(c.getFilesDir(), "assinaturas.txt");
        try (BufferedWriter w = new BufferedWriter(new FileWriter(f))) {
            for (String h : all) {
                w.write(h);
                w.newLine();
            }
        }
        reloadHashes();
        return added;
    }

    // ------------------------------------------------------------------ utilidades

    static String sha256(File f) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new FileInputStream(f)) {
                byte[] b = new byte[65536];
                int n;
                while ((n = in.read(b)) > 0) md.update(b, 0, n);
            }
            StringBuilder sb = new StringBuilder();
            for (byte x : md.digest()) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
    }

    static byte[] readHead(File f, int max) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            byte[] b = new byte[max];
            int n = in.read(b);
            if (n <= 0) return new byte[0];
            return Arrays.copyOf(b, n);
        }
    }

    static String strip(String p) {
        return p.startsWith("android.permission.") ? p.substring("android.permission.".length()) : p;
    }

    static String join(List<String> l, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < l.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(l.get(i));
        }
        return sb.toString();
    }

    static Det make(String kind, String name, String path, int score, String sha, List<String> reasons) {
        Det d = new Det();
        d.kind = kind;
        d.name = name;
        d.path = path;
        d.score = score;
        d.sha256 = sha;
        d.reasons = reasons;
        return d;
    }

    static boolean zipHas(File f, String entry) {
        try (ZipFile z = new ZipFile(f)) {
            return z.getEntry(entry) != null;
        } catch (Exception e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ análise de pacote (APK / app instalado)

    /** Pontua um pacote pelas permissões perigosas (inclui serviços e receivers protegidos). */
    static int scorePackage(Context c, PackageInfo pi, Set<String> a11y, boolean installed, List<String> reasons) {
        Set<String> have = new HashSet<>();
        if (pi.requestedPermissions != null) {
            for (String p : pi.requestedPermissions) have.add(strip(p));
        }
        if (pi.services != null) {
            for (ServiceInfo si : pi.services) if (si.permission != null) have.add(strip(si.permission));
        }
        if (pi.receivers != null) {
            for (ActivityInfo ai : pi.receivers) if (ai.permission != null) have.add(strip(ai.permission));
        }
        int total = 0;
        List<String> descs = new ArrayList<>();
        for (String[] p : PERMS) {
            if (have.contains(p[0])) {
                total += Integer.parseInt(p[1]);
                descs.add(p[2]);
            }
        }
        if (total < 25) return 0;
        int score = Math.min(total, 60);
        reasons.add("permissoes perigosas: " + join(descs.subList(0, Math.min(5, descs.size())), ", "));

        if (installed) {
            PackageManager pm = c.getPackageManager();
            String inst = null;
            try {
                if (Build.VERSION.SDK_INT >= 30) {
                    inst = pm.getInstallSourceInfo(pi.packageName).getInstallingPackageName();
                } else {
                    inst = pm.getInstallerPackageName(pi.packageName);
                }
            } catch (Exception ignored) {
            }
            boolean store = inst != null && STORES.contains(inst);
            if (!store) {
                score += 8;
                reasons.add("instalado fora de uma loja oficial");
            }
            if (pm.getLaunchIntentForPackage(pi.packageName) == null) {
                score += 15;
                reasons.add("sem icone no menu (app escondido)");
            }
            if (a11y != null && a11y.contains(pi.packageName)) {
                score += 15;
                reasons.add("acessibilidade ATIVADA para este app");
            }
            if (store) {
                score = score / 2;  // apps da loja oficial: bem menos suspeitos
                reasons.add("(instalado de loja oficial, pontuacao reduzida)");
            }
        }
        return Math.min(score, 100);
    }

    static int analyzeApkFile(Context c, File f, List<String> reasons) {
        int s = 0;
        try {
            PackageInfo pi = c.getPackageManager().getPackageArchiveInfo(f.getAbsolutePath(),
                    PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS);
            if (pi != null) s += scorePackage(c, pi, null, false, reasons);
        } catch (Exception ignored) {
        }
        try (ZipFile z = new ZipFile(f)) {
            boolean dropper = false;
            Enumeration<? extends ZipEntry> en = z.entries();
            while (en.hasMoreElements()) {
                String l = en.nextElement().getName().toLowerCase(Locale.ROOT);
                if ((l.startsWith("assets/") || l.startsWith("res/raw/"))
                        && (l.endsWith(".dex") || l.endsWith(".jar") || l.endsWith(".apk"))) {
                    dropper = true;
                }
            }
            if (dropper) {
                s += 10;
                reasons.add("carrega codigo/apps embutidos (dropper em potencial)");
            }
        } catch (Exception ignored) {
        }
        return s;
    }

    // ------------------------------------------------------------------ scan de arquivo

    public static Det scanFile(Context c, File f) {
        try {
            if (!f.isFile()) return null;
            long size = f.length();
            if (size == 0 || size > 150L * 1024 * 1024) return null;
            String name = f.getName().toLowerCase(Locale.ROOT);
            int dot = name.lastIndexOf('.');
            String ext = dot >= 0 ? name.substring(dot + 1) : "";
            if (MEDIA.contains(ext) && size > 2L * 1024 * 1024) return null;

            String sha = sha256(f);
            if (hashes(c).contains(sha)) {
                List<String> r = new ArrayList<>();
                r.add("hash na base de malware");
                return make("ASSINATURA", sha.equals(EICAR_SHA) ? "EICAR-Test-File" : "Base de malware",
                        f.getAbsolutePath(), 100, sha, r);
            }
            byte[] head = readHead(f, 8192);
            if (new String(head, StandardCharsets.ISO_8859_1).contains(EICAR)) {
                List<String> r = new ArrayList<>();
                r.add("padrao de bytes conhecido");
                return make("ASSINATURA", "EICAR-Test-File", f.getAbsolutePath(), 100, sha, r);
            }

            int score = 0;
            List<String> reasons = new ArrayList<>();
            if (DOUBLE_EXT.matcher(name).find()) {
                score += 50;
                reasons.add("dupla extensao enganosa");
            }
            boolean zip = head.length >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4;
            if (ext.equals("apk")) {
                score += analyzeApkFile(c, f, reasons);
            } else if (zip && DISGUISE.contains(ext) && zipHas(f, "AndroidManifest.xml")) {
                score += 50;
                reasons.add("APK disfarcado de ." + ext);
                score += analyzeApkFile(c, f, reasons);
            }
            if (score >= SUSPECT) {
                String kind = score >= MALICIOUS ? "MALICIOSO?" : "SUSPEITO";
                return make(kind, "Heuristica", f.getAbsolutePath(), Math.min(score, 100), sha, reasons);
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    // ------------------------------------------------------------------ apps instalados

    public static Set<String> enabledA11y(Context c) {
        Set<String> s = new HashSet<>();
        try {
            String v = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (v != null) {
                for (String part : v.split(":")) {
                    int i = part.indexOf('/');
                    if (i > 0) s.add(part.substring(0, i));
                }
            }
        } catch (Exception ignored) {
        }
        return s;
    }

    private static Set<String> TRUSTED_CERTS;

    static String sha256Bytes(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        StringBuilder sb = new StringBuilder();
        for (byte x : md.digest(data)) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    /** Certificados (SHA-256) que assinam o pacote. */
    static Set<String> certsOf(PackageManager pm, String pkg) {
        Set<String> out = new HashSet<>();
        if (Build.VERSION.SDK_INT < 28) return out;
        try {
            PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
            if (pi.signingInfo != null) {
                Signature[] sigs = pi.signingInfo.getApkContentsSigners();
                if (sigs != null) {
                    for (Signature sg : sigs) out.add(sha256Bytes(sg.toByteArray()));
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    /** Certificados de todos os apps do sistema (Samsung, Google, fabricante...). */
    static synchronized Set<String> trustedCerts(Context c) {
        if (TRUSTED_CERTS == null) {
            Set<String> s = new HashSet<>();
            PackageManager pm = c.getPackageManager();
            try {
                for (PackageInfo base : pm.getInstalledPackages(0)) {
                    ApplicationInfo ai = base.applicationInfo;
                    if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0) continue;
                    s.addAll(certsOf(pm, base.packageName));
                }
            } catch (Exception ignored) {
            }
            TRUSTED_CERTS = s;
        }
        return TRUSTED_CERTS;
    }

    /** App assinado pela mesma chave de um app do sistema = mesmo fabricante, nao pode ser forjado. */
    static boolean isTrustedVendor(Context c, String pkg) {
        Set<String> mine = certsOf(c.getPackageManager(), pkg);
        if (mine.isEmpty()) return false;
        Set<String> trusted = trustedCerts(c);
        for (String h : mine) if (trusted.contains(h)) return true;
        return false;
    }

    public static Det scanPackage(Context c, String pkg, Set<String> a11y) {
        try {
            PackageManager pm = c.getPackageManager();
            PackageInfo pi = pm.getPackageInfo(pkg,
                    PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS);
            ApplicationInfo ai = pi.applicationInfo;
            if (ai == null) return null;
            String label = String.valueOf(pm.getApplicationLabel(ai));
            String sha = null;
            try {
                sha = sha256(new File(ai.sourceDir));
            } catch (Exception ignored) {
            }
            Det d = null;
            if (sha != null && hashes(c).contains(sha)) {
                List<String> r = new ArrayList<>();
                r.add("hash do app na base de malware");
                d = make("ASSINATURA", "Base de malware", ai.sourceDir, 100, sha, r);
            } else if (isTrustedVendor(c, pkg)) {
                return null;  // mesma assinatura de apps do sistema (Samsung, Google...)
            } else {
                List<String> reasons = new ArrayList<>();
                int s = scorePackage(c, pi, a11y, true, reasons);
                if (s >= SUSPECT) {
                    d = make(s >= MALICIOUS ? "MALICIOSO?" : "SUSPEITO", "Heuristica", ai.sourceDir, s, sha, reasons);
                }
            }
            if (d != null) {
                d.isApp = true;
                d.pkg = pkg;
                d.label = label;
            }
            return d;
        } catch (Exception e) {
            return null;
        }
    }

    public static void scanInstalled(Context c, AtomicBoolean cancel, Progress p, Found cb) {
        Set<String> a11y = enabledA11y(c);
        List<PackageInfo> all = c.getPackageManager().getInstalledPackages(0);
        int i = 0;
        for (PackageInfo base : all) {
            if (cancel.get()) return;
            i++;
            ApplicationInfo ai = base.applicationInfo;
            if (ai == null) continue;
            if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            if (base.packageName.equals(c.getPackageName())) continue;
            p.update(i, base.packageName);
            Det d = scanPackage(c, base.packageName, a11y);
            if (d != null) cb.found(d);
        }
    }

    // ------------------------------------------------------------------ pastas

    public static List<File> quickRoots() {
        File st = Environment.getExternalStorageDirectory();
        String[] names = {"Download", "Documents", "Bluetooth", "Telegram", "WhatsApp/Media",
                "Android/media/com.whatsapp/WhatsApp/Media"};
        List<File> out = new ArrayList<>();
        for (String n : names) {
            File f = new File(st, n);
            if (f.exists()) out.add(f);
        }
        return out;
    }

    public static List<File> fullRoots() {
        List<File> out = new ArrayList<>();
        out.add(Environment.getExternalStorageDirectory());
        return out;
    }

    static void walk(File dir, AtomicBoolean cancel, Visitor v) {
        File[] list = dir.listFiles();
        if (list == null) return;
        for (File f : list) {
            if (cancel.get()) return;
            try {
                if (Files.isSymbolicLink(f.toPath())) continue;
            } catch (Exception ignored) {
            }
            if (f.isDirectory()) {
                String p = f.getAbsolutePath();
                if (p.endsWith("/Android/data") || p.endsWith("/Android/obb")) continue;
                walk(f, cancel, v);
            } else {
                v.file(f);
            }
        }
    }

    public static void scanPaths(Context c, List<File> roots, AtomicBoolean cancel, Progress p, Found cb) {
        final int[] n = {0};
        for (File r : roots) {
            if (r.isFile()) {
                Det d = scanFile(c, r);
                if (d != null) cb.found(d);
                continue;
            }
            walk(r, cancel, f -> {
                n[0]++;
                if (n[0] % 25 == 0) p.update(n[0], f.getPath());
                Det d = scanFile(c, f);
                if (d != null) cb.found(d);
            });
        }
    }
}
