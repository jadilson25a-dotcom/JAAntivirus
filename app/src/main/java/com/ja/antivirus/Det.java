package com.ja.antivirus;

import java.util.ArrayList;
import java.util.List;

/** Resultado de uma detecção (arquivo ou app instalado). */
public class Det {
    public String kind;      // ASSINATURA, MALICIOSO?, SUSPEITO
    public String name;      // nome da ameaça / "Heuristica"
    public String path;      // caminho do arquivo (ou do APK base)
    public String pkg;       // pacote, se for app instalado
    public String label;     // nome do app
    public String sha256;
    public int score;
    public boolean isApp;
    public List<String> reasons = new ArrayList<>();

    public boolean isSerious() {
        return "ASSINATURA".equals(kind) || score >= Engine.MALICIOUS;
    }
}
