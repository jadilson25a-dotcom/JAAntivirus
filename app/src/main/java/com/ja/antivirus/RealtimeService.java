package com.ja.antivirus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.net.Uri;
import android.os.Build;
import android.os.IBinder;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Proteção em tempo real: vigia as pastas de risco (Download, WhatsApp, Telegram...) e
 * avisa/quarentena arquivos novos; também verifica todo app que for instalado.
 */
public class RealtimeService extends Service {

    static final String CH_RT = "rt";
    static final String CH_AL = "alerta";

    private volatile boolean running = false;
    private Thread worker;
    private BroadcastReceiver pkgReceiver;
    private int notifId = 100;

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        createChannels();
        Notification n = new Notification.Builder(this, CH_RT)
                .setContentTitle("JA Antivirus")
                .setContentText("Protecao em tempo real ligada")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, n);
        }
        if (worker == null) {
            running = true;
            worker = new Thread(this::loop);
            worker.start();
            registerPkgReceiver();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        running = false;
        if (worker != null) worker.interrupt();
        if (pkgReceiver != null) {
            try {
                unregisterReceiver(pkgReceiver);
            } catch (Exception ignored) {
            }
        }
        super.onDestroy();
    }

    private void createChannels() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CH_RT, "Protecao ligada",
                NotificationManager.IMPORTANCE_LOW));
        nm.createNotificationChannel(new NotificationChannel(CH_AL, "Alertas de ameacas",
                NotificationManager.IMPORTANCE_HIGH));
    }

    private void alert(String title, String text) {
        Notification n = new Notification.Builder(this, CH_AL)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .build();
        getSystemService(NotificationManager.class).notify(notifId++, n);
    }

    private void registerPkgReceiver() {
        pkgReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                Uri u = intent.getData();
                if (u == null) return;
                final String pkg = u.getSchemeSpecificPart();
                new Thread(() -> {
                    Det d = Engine.scanPackage(RealtimeService.this, pkg, Engine.enabledA11y(RealtimeService.this));
                    if (d != null) {
                        alert("App suspeito instalado: " + d.label,
                                d.kind + " (" + d.score + " pontos)\n" + Engine.join(d.reasons, "; ")
                                        + "\nAbra o JA Antivirus para desinstalar.");
                    }
                }).start();
            }
        };
        IntentFilter f = new IntentFilter(Intent.ACTION_PACKAGE_ADDED);
        f.addDataScheme("package");
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(pkgReceiver, f, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(pkgReceiver, f);
        }
    }

    private void collect(File dir, int depth, List<File> out) {
        File[] list = dir.listFiles();
        if (list == null) return;
        for (File f : list) {
            if (f.isDirectory()) {
                if (depth < 3) collect(f, depth + 1, out);
            } else {
                out.add(f);
            }
        }
    }

    private List<File> snapshot() {
        List<File> out = new ArrayList<>();
        for (File r : Engine.quickRoots()) collect(r, 0, out);
        return out;
    }

    private void loop() {
        Map<String, Long> seen = new HashMap<>();
        for (File f : snapshot()) seen.put(f.getAbsolutePath(), f.lastModified());
        while (running) {
            try {
                Thread.sleep(4000);
            } catch (InterruptedException e) {
                return;
            }
            long now = System.currentTimeMillis();
            for (File f : snapshot()) {
                if (!running) return;
                long m = f.lastModified();
                Long old = seen.get(f.getAbsolutePath());
                if (old != null && old.longValue() == m) continue;
                if (now - m < 2000) continue;  // ainda sendo gravado
                seen.put(f.getAbsolutePath(), m);
                Det d = Engine.scanFile(this, f);
                if (d == null) continue;
                String acao = "Abra o JA Antivirus para tratar.";
                if (d.isSerious()) {
                    String id = Quarantine.quarantine(this, d);
                    if (id != null) acao = "Enviado para a quarentena.";
                }
                alert("Ameaca detectada: " + d.name,
                        f.getName() + "\n" + Engine.join(d.reasons, "; ") + "\n" + acao);
            }
        }
    }
}
