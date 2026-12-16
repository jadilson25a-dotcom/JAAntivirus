package com.ja.antivirus;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

public class MainActivity extends Activity {

    interface Job {
        void run(AtomicBoolean cancel, Engine.Progress p, Engine.Found f) throws Exception;
    }

    private static final int BG = 0xFF0F1A24;
    private static final int CARD = 0xFF1B2733;
    private static final int GREEN = 0xFF2ECC71;

    private LinearLayout results;
    private TextView status;
    private ProgressBar bar;
    private Button stopBtn;
    private Switch rtSwitch;
    private SharedPreferences sp;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicBoolean cancel = new AtomicBoolean(false);
    private volatile boolean busy = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        sp = getSharedPreferences("ja", MODE_PRIVATE);
        buildUi();
    }

    // ------------------------------------------------------------------ UI

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private Button button(String text, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        GradientDrawable g = new GradientDrawable();
        g.setColor(0xFF24394D);
        g.setCornerRadius(dp(10));
        b.setBackground(g);
        b.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        b.setLayoutParams(lp);
        return b;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        scroll.setFillViewport(true);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(16), dp(40), dp(16), dp(24));
        scroll.addView(col);

        TextView title = new TextView(this);
        title.setText("JA Antivirus");
        title.setTextColor(GREEN);
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        col.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Verifica apps instalados e arquivos (APKs, downloads, WhatsApp).");
        sub.setTextColor(0xFF9FB3C8);
        sub.setPadding(0, 0, 0, dp(8));
        col.addView(sub);

        status = new TextView(this);
        status.setText("Pronto. Assinaturas: " + Engine.hashes(this).size());
        status.setTextColor(Color.WHITE);
        status.setPadding(0, dp(6), 0, dp(6));
        col.addView(status);

        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setIndeterminate(true);
        bar.setVisibility(View.GONE);
        col.addView(bar);

        col.addView(button("Verificar apps instalados", v -> runScan("Verificando apps instalados...",
                (c, p, f) -> Engine.scanInstalled(this, c, p, f))));
        col.addView(button("Scan rapido de arquivos", v -> {
            if (!ensureStorage()) return;
            runScan("Escaneando Download, Documentos, WhatsApp...",
                    (c, p, f) -> Engine.scanPaths(this, Engine.quickRoots(), c, p, f));
        }));
        col.addView(button("Scan completo do armazenamento", v -> {
            if (!ensureStorage()) return;
            runScan("Escaneando todo o armazenamento...",
                    (c, p, f) -> Engine.scanPaths(this, Engine.fullRoots(), c, p, f));
        }));
        col.addView(button("Limpeza de privacidade (sobras de fotos)", v -> runPrivacy()));
        col.addView(button("Quarentena", v -> showQuarantine()));
        col.addView(button("Atualizar assinaturas", v -> updateSignatures()));
        col.addView(button("Criar arquivo de teste EICAR", v -> createEicar()));

        stopBtn = button("Parar scan", v -> cancel.set(true));
        stopBtn.setVisibility(View.GONE);
        col.addView(stopBtn);

        rtSwitch = new Switch(this);
        rtSwitch.setText("Protecao em tempo real");
        rtSwitch.setTextColor(Color.WHITE);
        rtSwitch.setPadding(0, dp(12), 0, dp(12));
        rtSwitch.setChecked(sp.getBoolean("rt", false));
        rtSwitch.setOnCheckedChangeListener((cb, on) -> toggleRealtime(on));
        col.addView(rtSwitch);

        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        col.addView(results);

        setContentView(scroll);
        if (sp.getBoolean("rt", false) && hasStorage()) startRealtime();
    }

    private void addInfo(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextColor(0xFF9FB3C8);
        t.setPadding(0, dp(12), 0, 0);
        results.addView(t);
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD);
        g.setCornerRadius(dp(12));
        c.setBackground(g);
        c.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        c.setLayoutParams(lp);
        return c;
    }

    private void addResult(Det d) {
        LinearLayout card = card();
        TextView t = new TextView(this);
        String head = d.isApp ? d.label + " (" + d.pkg + ")" : d.path;
        t.setText(d.kind + "  -  " + d.name + "  (" + d.score + " pontos)\n" + head + "\n"
                + Engine.join(d.reasons, "; "));
        t.setTextColor(d.isSerious() ? 0xFFFF6B6B : 0xFFFFB454);
        card.addView(t);

        final Button action;
        if (d.isApp) {
            action = button("Desinstalar", v -> startActivity(
                    new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + d.pkg))));
        } else {
            action = button("Enviar para quarentena", null);
            action.setOnClickListener(v -> {
                String id = Quarantine.quarantine(this, d);
                if (id != null) {
                    action.setText("Em quarentena");
                    action.setEnabled(false);
                } else {
                    toast("Nao foi possivel mover o arquivo");
                }
            });
        }
        card.addView(action);
        results.addView(card);
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    // ------------------------------------------------------------------ scan

    private void runScan(String title, Job job) {
        if (busy) {
            toast("Ja existe um scan em andamento. Toque em Parar.");
            return;
        }
        busy = true;
        cancel.set(false);
        results.removeAllViews();
        bar.setVisibility(View.VISIBLE);
        stopBtn.setVisibility(View.VISIBLE);
        status.setText(title);
        final int[] found = {0};
        final long t0 = System.currentTimeMillis();
        new Thread(() -> {
            try {
                job.run(cancel,
                        (n, what) -> ui.post(() -> status.setText(n + " itens... " + tail(what))),
                        d -> ui.post(() -> {
                            found[0]++;
                            addResult(d);
                        }));
            } catch (Throwable t) {
                ui.post(() -> status.setText("Erro: " + t));
            }
            ui.post(() -> {
                busy = false;
                bar.setVisibility(View.GONE);
                stopBtn.setVisibility(View.GONE);
                long sec = (System.currentTimeMillis() - t0) / 1000;
                status.setText((cancel.get() ? "Interrompido: " : "Concluido: ") + found[0]
                        + " ameaca(s)/suspeito(s) em " + sec + "s");
                if (found[0] == 0) addInfo("Nenhuma ameaca encontrada.");
            });
        }).start();
    }

    private String tail(String s) {
        return s.length() > 60 ? "..." + s.substring(s.length() - 57) : s;
    }

    // ------------------------------------------------------------------ permissões

    private boolean hasStorage() {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
                && checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    private boolean ensureStorage() {
        if (hasStorage()) return true;
        if (Build.VERSION.SDK_INT >= 30) {
            toast("Ative 'Permitir acesso a todos os arquivos' e volte ao app.");
            Intent i = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:" + getPackageName()));
            startActivity(i);
        } else {
            requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE}, 1);
        }
        return false;
    }

    // ------------------------------------------------------------------ tempo real

    private void startRealtime() {
        startForegroundService(new Intent(this, RealtimeService.class));
    }

    private void toggleRealtime(boolean on) {
        sp.edit().putBoolean("rt", on).apply();
        if (on) {
            if (Build.VERSION.SDK_INT >= 33
                    && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
            }
            if (!ensureStorage()) {
                toast("Depois de liberar o acesso, ligue a protecao de novo.");
                rtSwitch.setChecked(false);
                return;
            }
            startRealtime();
            toast("Protecao em tempo real ligada");
        } else {
            stopService(new Intent(this, RealtimeService.class));
        }
    }

    // ------------------------------------------------------------------ limpeza de privacidade

    private void runPrivacy() {
        if (!ensureStorage()) return;
        if (busy) {
            toast("Ja existe um scan em andamento. Toque em Parar.");
            return;
        }
        busy = true;
        cancel.set(false);
        results.removeAllViews();
        bar.setVisibility(View.VISIBLE);
        stopBtn.setVisibility(View.VISIBLE);
        status.setText("Procurando sobras de fotos...");
        new Thread(() -> {
            Privacy.Report r = null;
            String err = null;
            try {
                r = Privacy.scan(cancel, (n, what) -> ui.post(() -> status.setText(n + " arquivos... " + tail(what))));
            } catch (Throwable t) {
                err = t.toString();
            }
            final Privacy.Report rep = r;
            final String e = err;
            ui.post(() -> {
                busy = false;
                bar.setVisibility(View.GONE);
                stopBtn.setVisibility(View.GONE);
                if (rep == null) {
                    status.setText("Erro: " + e);
                    return;
                }
                showPrivacy(rep);
            });
        }).start();
    }

    private TextView cardText(LinearLayout card, String text, int color) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextColor(color);
        card.addView(t);
        return t;
    }

    private void showPrivacy(Privacy.Report r) {
        results.removeAllViews();
        status.setText(r.cancelled ? "Interrompido (resultado parcial)" : "Limpeza de privacidade: concluido");

        // Miniaturas escondidas: podem ser apagadas
        LinearLayout c1 = card();
        cardText(c1, "Miniaturas escondidas (.thumbnails)\n"
                + r.thumbs.files.size() + " arquivos  |  " + Privacy.size(r.thumbs.bytes)
                + "\nGrandes (quase a foto inteira): " + r.thumbs.big
                + "\nSao copias pequenas de fotos, inclusive de fotos ja apagadas. "
                + "Apagar e seguro: a galeria recria as das fotos que ainda existem.", Color.WHITE);
        if (!r.thumbs.files.isEmpty()) {
            final Button del = button("Apagar miniaturas", null);
            del.setOnClickListener(v -> new AlertDialog.Builder(this)
                    .setTitle("Apagar miniaturas?")
                    .setMessage("Vou apagar " + r.thumbs.files.size() + " miniaturas ("
                            + Privacy.size(r.thumbs.bytes) + "). Tuas fotos de verdade NAO sao apagadas.")
                    .setPositiveButton("Apagar", (d, w) -> {
                        del.setEnabled(false);
                        del.setText("Apagando...");
                        new Thread(() -> {
                            int[] res = Privacy.deleteThumbs(r.thumbs);
                            ui.post(() -> {
                                del.setText("Apagados: " + res[0] + (res[1] > 0 ? "  |  Falhas: " + res[1] : ""));
                            });
                        }).start();
                    })
                    .setNegativeButton("Cancelar", null)
                    .show());
            c1.addView(del);
        }
        results.addView(c1);

        // Lixeira da galeria: fotos inteiras, so mostra
        LinearLayout c2 = card();
        cardText(c2, "Lixeira da galeria\n"
                + r.trash.files.size() + " arquivos  |  " + Privacy.size(r.trash.bytes)
                + (r.trash.files.isEmpty()
                ? "\nNada encontrado aqui. No Samsung a lixeira pode ficar numa area protegida: "
                + "confira em Galeria > menu > Lixeira."
                : "\nSao fotos INTEIRAS que voce apagou. Para sumirem de vez, esvazie a lixeira "
                + "dentro do app da Galeria / Google Fotos."), 0xFFFFB454);
        results.addView(c2);

        // WhatsApp: so mostra
        LinearLayout c3 = card();
        cardText(c3, "Fotos e videos do WhatsApp\n"
                + r.whatsapp.files.size() + " arquivos  |  " + Privacy.size(r.whatsapp.bytes)
                + "\nFoto apagada da galeria pode continuar aqui (inclusive na pasta Sent, "
                + "das que voce enviou). Revise pelo app Meus Arquivos.", 0xFF9FB3C8);
        results.addView(c3);

        // Teste de permissão
        if (r.photosSeen == 0 && r.whatsapp.files.isEmpty()) {
            addInfo("Atencao: o app nao enxergou nenhuma foto normal. Confira se 'Acesso a todos "
                    + "os arquivos' esta ligado para o JA Antivirus.");
        } else {
            addInfo("Fotos normais vistas no aparelho: " + r.photosSeen + " (permissao OK).");
        }
    }

    // ------------------------------------------------------------------ quarentena

    private void showQuarantine() {
        results.removeAllViews();
        List<String[]> items = Quarantine.list(this);
        status.setText("Quarentena: " + items.size() + " item(ns)");
        if (items.isEmpty()) {
            addInfo("Quarentena vazia.");
            return;
        }
        for (String[] it : items) {
            final String id = it[0];
            final LinearLayout card = card();
            TextView t = new TextView(this);
            t.setText(it[2] + "  -  " + it[3] + "\n" + it[1]);
            t.setTextColor(Color.WHITE);
            card.addView(t);
            card.addView(button("Restaurar (pode ser perigoso)", v -> {
                File f = Quarantine.restore(this, id);
                toast(f != null ? "Restaurado em " + f.getName() : "Falha ao restaurar");
                showQuarantine();
            }));
            card.addView(button("Excluir definitivamente", v -> {
                Quarantine.delete(this, id);
                showQuarantine();
            }));
            results.addView(card);
        }
    }

    // ------------------------------------------------------------------ assinaturas

    private void updateSignatures() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(20), dp(10), dp(20), 0);
        final EditText url = new EditText(this);
        url.setText(sp.getString("url", Engine.DEFAULT_FEED));
        final EditText key = new EditText(this);
        key.setHint("Chave Auth-Key do abuse.ch (se pedir)");
        key.setText(sp.getString("key", ""));
        l.addView(url);
        l.addView(key);
        new AlertDialog.Builder(this)
                .setTitle("Atualizar assinaturas")
                .setView(l)
                .setPositiveButton("Baixar", (dlg, w) -> {
                    final String u = url.getText().toString().trim();
                    final String k = key.getText().toString().trim();
                    sp.edit().putString("url", u).putString("key", k).apply();
                    status.setText("Baixando assinaturas...");
                    new Thread(() -> {
                        try {
                            int added = Engine.downloadSignatures(this, u, k);
                            ui.post(() -> status.setText("Assinaturas atualizadas: +" + added
                                    + " (total " + Engine.hashes(this).size() + ")"));
                        } catch (Exception e) {
                            ui.post(() -> status.setText("Falha ao atualizar: " + e.getMessage()
                                    + " (o abuse.ch pode exigir uma chave gratuita em auth.abuse.ch)"));
                        }
                    }).start();
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    // ------------------------------------------------------------------ teste

    private void createEicar() {
        if (!ensureStorage()) return;
        try {
            File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
            dir.mkdirs();
            File f = new File(dir, "teste-eicar.txt");
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) {
                out.write(Engine.EICAR.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
            }
            toast("Arquivo de teste criado em Download. Rode o scan rapido (ou ligue o tempo real).");
        } catch (Exception e) {
            toast("Erro: " + e.getMessage());
        }
    }
}
