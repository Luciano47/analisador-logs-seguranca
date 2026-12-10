#!/usr/bin/env python3
"""
Passo 4 da trilha: séries temporais — detectar picos de ataque no tempo.

Nos passos 1 a 3 a pergunta era "QUEM está atacando?". Aqui a pergunta é
"QUANDO o ataque acontece?": o log é cortado em janelas de tempo
(ex.: 5 minutos) e cada janela é comparada com o comportamento típico
do próprio servidor. Uma janela muito acima do normal — requisições,
erros, falhas de login ou padrões de ataque — é um pico suspeito.

Método: z-score robusto (mediana + MAD). A média e o desvio padrão
comuns são "puxados" pelo próprio ataque; a mediana e o MAD
(median absolute deviation) resistem a isso, então o pico não
esconde a si mesmo. Além do z, cada métrica tem um mínimo absoluto,
para uma janelinha com 2 erros não virar alarme num servidor quieto.

Com 3+ dias de log, a comparação é contra a MESMA HORA dos outros
dias (sazonalidade): o pico de tráfego das 14h é normal às 14h e
seria suspeito às 3h da manhã. Com menos dados, compara com o
período inteiro.

Uso:
    python3 series_temporais.py                       # teste simulado (3 dias)
    python3 series_temporais.py exemplo-acesso.log    # log de verdade
    python3 series_temporais.py acesso.log --janela 1h --csv picos.csv
    python3 series_temporais.py acesso.log --grafico picos.png

Código de saída: 0 = sem picos, 1 = picos encontrados, 2 = erro.
Dá para agendar (cron) e usar o código de saída como gatilho de
alerta — esse é o passo 5 da trilha.

Dependências: pandas e numpy (matplotlib só para --grafico).
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from analise_pandas import log_para_dataframe

# Métricas vigiadas em cada janela e o mínimo absoluto para alarmar.
# O mínimo evita falso alarme em servidor com pouco tráfego: z alto
# com 2 falhas de login não é força bruta; com 10, é.
METRICAS = {
    "requisicoes": 30,
    "erros": 10,
    "falhas_login": 5,
    "ataques": 3,
}


def serie_temporal(df: pd.DataFrame, janela: str = "5min") -> pd.DataFrame:
    """Corta o log em janelas de tempo e conta cada métrica por janela.

    Janelas sem nenhuma requisição entram com zero — é isso que faz o
    silêncio da madrugada contar como "normal" na comparação.
    """
    indexado = df.set_index("momento").sort_index()
    serie = pd.DataFrame({
        "requisicoes": indexado.resample(janela).size(),
        "erros": indexado["erro"].resample(janela).sum(),
        "falhas_login": indexado["falha_login"].resample(janela).sum(),
        "ataques": indexado["padrao_ataque"].resample(janela).sum(),
        "ips_unicos": indexado["ip"].resample(janela).nunique(),
    })
    return serie.fillna(0).astype(int)


def z_robusto(valores: pd.Series) -> pd.Series:
    """Distância de cada valor até a mediana, em unidades de MAD.

    z acima de ~3,5 já é incomum. Se o MAD é zero (mais da metade das
    janelas com o mesmo valor, comum em métricas raras como ataques),
    usa 1 como escala: cada unidade acima da mediana conta 1 z.

    Com 3+ dias, mediana e MAD são calculados por hora do dia:
    comparar as 14h com as 14h dos outros dias, e não com a
    madrugada — senão todo horário comercial vira "pico".
    """
    if valores.index.normalize().nunique() >= 3:
        horas = valores.index.hour
        mediana = valores.groupby(horas).transform("median")
        mad = (valores - mediana).abs().groupby(horas).transform("median")
    else:
        mediana = valores.median()
        mad = (valores - mediana).abs().median()
    escala = mad.where(mad > 0, 1.0) if isinstance(mad, pd.Series) \
        else (mad if mad > 0 else 1.0)
    return 0.6745 * (valores - mediana) / escala


def detectar_picos(serie: pd.DataFrame, limiar_z: float = 3.5) -> pd.DataFrame:
    """Devolve só as janelas-pico, com o motivo de cada alarme."""
    resultado = serie.copy()
    motivos = []
    for metrica, minimo in METRICAS.items():
        z = z_robusto(serie[metrica])
        resultado[f"z_{metrica}"] = z.round(1)
        motivos.append(
            np.where((z >= limiar_z) & (serie[metrica] >= minimo),
                     metrica, ""))
    resultado["motivo"] = [
        ", ".join(m for m in linha if m) for linha in zip(*motivos)]
    picos = resultado[resultado["motivo"] != ""].copy()
    colunas_z = [f"z_{m}" for m in METRICAS]
    picos["z_maximo"] = picos[colunas_z].max(axis=1)
    return picos.sort_values("z_maximo", ascending=False)


def gerar_serie_simulada(dias: int = 3, semente: int = 11,
                         com_ataques: bool = True) -> pd.DataFrame:
    """3 dias de tráfego normal (janelas de 5 min) + ataques injetados.

    O tráfego segue o relógio: quieto de madrugada, movimentado no
    horário comercial. Os ataques injetados são os clássicos da
    trilha: força bruta às 3h, varredura de erros e um pico de
    requisições. A coluna pico_real marca onde injetamos, para medir
    se a detecção acertou — num log real, ninguém sabe a verdade.
    """
    rng = np.random.default_rng(semente)
    janelas = pd.date_range("2026-12-08", periods=dias * 24 * 12,
                            freq="5min", tz="America/Sao_Paulo")
    hora = janelas.hour + janelas.minute / 60
    # Curva do dia: base 3 + pico no meio do dia (gaussiana centrada 14h)
    esperado = 3 + 22 * np.exp(-((hora - 14) ** 2) / 18)
    requisicoes = rng.poisson(esperado)
    erros = rng.binomial(requisicoes, 0.03)
    falhas = rng.poisson(0.05, len(janelas))
    ataques = np.zeros(len(janelas), dtype=int)
    pico_real = np.zeros(len(janelas), dtype=bool)

    serie = pd.DataFrame({
        "requisicoes": requisicoes,
        "erros": erros,
        "falhas_login": falhas,
        "ataques": ataques,
        "ips_unicos": np.maximum(1, (requisicoes * 0.6).astype(int)),
        "pico_real": pico_real,
    }, index=janelas)

    if com_ataques:
        # 1) Força bruta: dia 2, 03:00–03:20 (5 janelas)
        alvo = serie.between_time("03:00", "03:20").index
        alvo = [t for t in alvo if t.day == 9]
        serie.loc[alvo, "falhas_login"] += rng.integers(25, 40, len(alvo))
        serie.loc[alvo, "requisicoes"] += serie.loc[alvo, "falhas_login"]
        serie.loc[alvo, "erros"] += serie.loc[alvo, "falhas_login"]
        serie.loc[alvo, "pico_real"] = True
        # 2) Varredura (scanner): dia 2, 04:00–04:10 (3 janelas de 404)
        alvo = [t for t in serie.between_time("04:00", "04:10").index
                if t.day == 9]
        serie.loc[alvo, "erros"] += rng.integers(40, 60, len(alvo))
        serie.loc[alvo, "requisicoes"] += serie.loc[alvo, "erros"]
        serie.loc[alvo, "pico_real"] = True
        # 3) SQL injection em rajada: dia 3, 22:30–22:40 (3 janelas)
        alvo = [t for t in serie.between_time("22:30", "22:40").index
                if t.day == 10]
        serie.loc[alvo, "ataques"] += rng.integers(8, 15, len(alvo))
        serie.loc[alvo, "requisicoes"] += serie.loc[alvo, "ataques"]
        serie.loc[alvo, "pico_real"] = True
    return serie


def avaliar(serie: pd.DataFrame, picos: pd.DataFrame) -> None:
    """Compara os picos detectados com os ataques injetados."""
    reais = set(serie.index[serie["pico_real"]])
    detectados = set(picos.index)
    tp = len(reais & detectados)
    fp = len(detectados - reais)
    precisao = tp / (tp + fp) if tp + fp else 0
    revocacao = tp / len(reais) if reais else 0
    print("\nAvaliação (ataques injetados na simulação):")
    print(f"  Janelas de ataque detectadas: {tp} de {len(reais)}")
    print(f"  Falsos alarmes              : {fp} janela(s) normal(is)")
    print(f"  Precisão                    : {precisao:.0%}")
    print(f"  Revocação (recall)          : {revocacao:.0%}")


def salvar_grafico(serie: pd.DataFrame, picos: pd.DataFrame,
                   caminho: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, eixos = plt.subplots(2, 1, figsize=(10, 6), sharex=True)
    for eixo, metrica, cor in [
            (eixos[0], "requisicoes", "#2d5a7b"),
            (eixos[1], "falhas_login", "#7b2d4e")]:
        eixo.plot(serie.index, serie[metrica], color=cor, linewidth=0.8)
        # Marca só os picos em que ESTA métrica foi motivo do alarme
        marcados = picos[picos["motivo"].str.contains(metrica)] \
            if not picos.empty else picos
        if not marcados.empty:
            eixo.scatter(marcados.index, marcados[metrica], color="red",
                         s=45, zorder=5, label="pico detectado")
            eixo.legend()
        eixo.set_ylabel(metrica)
    eixos[0].set_title("Séries temporais do log — picos em vermelho")
    fig.tight_layout()
    fig.savefig(caminho, dpi=120)
    plt.close(fig)


def imprimir(serie: pd.DataFrame, picos: pd.DataFrame, janela: str) -> None:
    print("=" * 62)
    print("  SÉRIES TEMPORAIS — DETECÇÃO DE PICOS (PASSO 4)")
    print("=" * 62)
    print(f"Janelas de {janela}: {len(serie)} | "
          f"período: {serie.index.min()} até {serie.index.max()}")
    print("\nComportamento típico por janela (mediana):")
    for metrica in METRICAS:
        print(f"  {metrica:<14} mediana {serie[metrica].median():.0f} | "
              f"máximo {serie[metrica].max()}")
    if picos.empty:
        print("\nNenhum pico suspeito. ✅")
        return
    print(f"\n⚠️  {len(picos)} janela(s)-pico (maior z primeiro):")
    colunas = list(METRICAS) + ["ips_unicos", "z_maximo", "motivo"]
    print(picos[colunas].to_string())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Detecção de picos de ataque em séries temporais")
    parser.add_argument("arquivo", nargs="?",
                        help="log real (Apache/Nginx); sem arquivo, "
                             "usa a simulação de 3 dias")
    parser.add_argument("--janela", default="5min",
                        help="tamanho da janela de tempo (padrão: 5min; "
                             "ex.: 1min, 15min, 1h)")
    parser.add_argument("--limiar", type=float, default=3.5,
                        help="z robusto mínimo para alarmar (padrão: 3.5)")
    parser.add_argument("--csv", metavar="SAIDA",
                        help="salva as janelas-pico em CSV")
    parser.add_argument("--grafico", metavar="PNG",
                        help="salva o gráfico da série com picos marcados")
    args = parser.parse_args(argv)

    if args.arquivo:
        caminho = Path(args.arquivo)
        if not caminho.exists():
            print(f"Erro: arquivo não encontrado: {caminho}",
                  file=sys.stderr)
            return 2
        df = log_para_dataframe(
            caminho.read_text(encoding="utf-8", errors="replace"))
        if df.empty:
            print("Nenhuma linha de log reconhecida.", file=sys.stderr)
            return 1
        serie = serie_temporal(df, args.janela)
        simulado = False
    else:
        serie = gerar_serie_simulada()
        simulado = True

    picos = detectar_picos(serie.drop(columns=["pico_real"], errors="ignore"),
                           args.limiar)
    imprimir(serie, picos, args.janela if not simulado else "5min")
    if simulado:
        avaliar(serie, picos)
    if args.csv:
        picos.to_csv(args.csv)
        print(f"\nPicos salvos em {args.csv}")
    if args.grafico:
        salvar_grafico(serie, picos, Path(args.grafico))
        print(f"Gráfico salvo: {args.grafico}")
    return 1 if not picos.empty else 0


if __name__ == "__main__":
    sys.exit(main())
