package com.ja.antivirus;

import android.content.Context;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/** Quarentena reversível: o arquivo é movido para a pasta privada do app e embaralhado (XOR). */
public class Quarantine {

    static File dir(Context c) {
        File d = new File(c.getFilesDir(), "quarentena");
        d.mkdirs();
        return d;
    }

    static File indexFile(Context c) {
        return new File(c.getFilesDir(), "quarentena.json");
    }

    static synchronized JSONObject load(Context c) {
        try {
            File f = indexFile(c);
            if (!f.exists()) return new JSONObject();
            return new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    static synchronized void save(Context c, JSONObject o) {
        try (OutputStream out = new FileOutputStream(indexFile(c))) {
            out.write(o.toString().getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    static void xor(File src, File dst) throws IOException {
        try (InputStream in = new FileInputStream(src); OutputStream out = new FileOutputStream(dst)) {
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) > 0) {
                for (int i = 0; i < n; i++) b[i] ^= 0x5A;
                out.write(b, 0, n);
            }
        }
    }

    /** Move o arquivo detectado para a quarentena. Retorna o ID ou null se falhar. */
    public static String quarantine(Context c, Det d) {
        if (d.isApp) return null;
        File src = new File(d.path);
        String id = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        File dst = new File(dir(c), id + ".quar");
        try {
            xor(src, dst);
            if (!src.delete()) {
                dst.delete();
                return null;
            }
        } catch (IOException e) {
            dst.delete();
            return null;
        }
        try {
            JSONObject o = load(c);
            JSONObject it = new JSONObject();
            it.put("original", d.path);
            it.put("name", d.name);
            it.put("kind", d.kind);
            it.put("date", new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(new Date()));
            o.put(id, it);
            save(c, o);
        } catch (Exception ignored) {
        }
        return id;
    }

    /** Lista: cada item é {id, original, nome, data}. */
    public static List<String[]> list(Context c) {
        List<String[]> out = new ArrayList<>();
        JSONObject o = load(c);
        Iterator<String> it = o.keys();
        while (it.hasNext()) {
            String id = it.next();
            JSONObject v = o.optJSONObject(id);
            if (v == null) continue;
            out.add(new String[]{id, v.optString("original"), v.optString("name"), v.optString("date")});
        }
        return out;
    }

    public static File restore(Context c, String id) {
        try {
            JSONObject o = load(c);
            JSONObject v = o.optJSONObject(id);
            if (v == null) return null;
            File dest = new File(v.optString("original"));
            if (dest.exists()) dest = new File(dest.getParentFile(), dest.getName() + ".restaurado");
            if (dest.getParentFile() != null) dest.getParentFile().mkdirs();
            File q = new File(dir(c), id + ".quar");
            xor(q, dest);
            q.delete();
            o.remove(id);
            save(c, o);
            return dest;
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean delete(Context c, String id) {
        JSONObject o = load(c);
        if (o.optJSONObject(id) == null) return false;
        new File(dir(c), id + ".quar").delete();
        o.remove(id);
        save(c, o);
        return true;
    }
}
