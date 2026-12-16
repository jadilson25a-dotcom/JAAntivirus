package com.ja.antivirus;

import android.os.Environment;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Limpeza de privacidade: procura as "sobras" de fotos que o Android guarda
 * escondidas (miniaturas, lixeira da galeria, mídia do WhatsApp).
 * Só as miniaturas são apagadas pelo app: elas são recriadas pela galeria
 * para as fotos que ainda existem, então apagar não perde nenhuma foto.
 */
public class Privacy {

    /** Uma categoria de arquivos encontrados. */
    public static class Group {
        public final List<File> files = new ArrayList<>();
        public long bytes = 0;
        public int big = 0;   // miniaturas grandes (>= 100 KB), quase a foto inteira

        void add(File f) {
            long len = f.length();
            files.add(f);
            bytes += len;
            if (len >= 100 * 1024) big++;
        }
    }

    public static class Report {
        public final Group thumbs = new Group();    // miniaturas escondidas (podem ser apagadas)
        public final Group trash = new Group();     // lixeira da galeria (fotos inteiras)
        public final Group whatsapp = new Group();  // fotos e vídeos do WhatsApp
        public int photosSeen = 0;                  // fotos normais vistas (teste de permissão)
        public boolean cancelled = false;
    }

    private static final String[] MEDIA = {
            ".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".gif",
            ".mp4", ".3gp", ".mkv", ".mov", ".webm"
    };

    private static boolean isMedia(String lower) {
        for (String e : MEDIA) if (lower.endsWith(e)) return true;
        return false;
    }

    /** Varre todo o armazenamento interno (menos Android/data e Android/obb, que são bloqueadas). */
    public static Report scan(AtomicBoolean cancel, Engine.Progress p) {
        Report r = new Report();
        File root = Environment.getExternalStorageDirectory();
        int[] count = {0};
        walk(root, root, r, cancel, p, count, false, false, 0);
        r.cancelled = cancel.get();
        return r;
    }

    private static void walk(File root, File dir, Report r, AtomicBoolean cancel, Engine.Progress p,
                             int[] count, boolean inThumbs, boolean inTrash, int depth) {
        if (cancel.get() || depth > 25) return;
        File[] list = dir.listFiles();
        if (list == null) return;

        for (File f : list) {
            if (cancel.get()) return;
            String name = f.getName();
            String lower = name.toLowerCase(Locale.ROOT);

            if (f.isDirectory()) {
                String rel = relative(root, f).toLowerCase(Locale.ROOT);
                if (rel.equals("android/data") || rel.equals("android/obb")) continue;
                boolean thumbsDir = inThumbs || lower.equals(".thumbnails") || lower.equals(".thumbcache");
                boolean trashDir = inTrash || rel.equals("android/.trash")
                        || lower.equals(".trash") || lower.equals(".recyclebin");
                walk(root, f, r, cancel, p, count, thumbsDir, trashDir, depth + 1);
                continue;
            }

            count[0]++;
            if (p != null && count[0] % 200 == 0) p.update(count[0], f.getPath());

            String rel = relative(root, f);
            if (inThumbs || lower.startsWith(".thumbdata")) {
                r.thumbs.add(f);
            } else if (inTrash || lower.startsWith(".trashed-")) {
                r.trash.add(f);
            } else if (rel.contains("WhatsApp/Media/") && isMedia(lower)) {
                r.whatsapp.add(f);
            } else if (isMedia(lower)) {
                r.photosSeen++;
            }
        }
    }

    private static String relative(File root, File f) {
        String rp = root.getAbsolutePath();
        String fp = f.getAbsolutePath();
        return fp.startsWith(rp + "/") ? fp.substring(rp.length() + 1) : fp;
    }

    /** Apaga as miniaturas. Devolve {apagados, falhas}. */
    public static int[] deleteThumbs(Group g) {
        int ok = 0, fail = 0;
        for (File f : g.files) {
            if (f.delete()) ok++;
            else fail++;
        }
        return new int[]{ok, fail};
    }

    public static String size(long b) {
        String[] u = {"B", "KB", "MB", "GB"};
        double v = b;
        int i = 0;
        while (v >= 1024 && i < u.length - 1) {
            v /= 1024;
            i++;
        }
        return String.format(Locale.ROOT, "%.1f %s", v, u[i]);
    }
}
