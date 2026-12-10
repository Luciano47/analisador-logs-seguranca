#!/usr/bin/env python3
"""
Passo 2 da trilha: análise de logs com pandas (ciência de dados).

Transforma o log do servidor numa tabela (DataFrame) e responde perguntas
com dados: tráfego por hora, códigos HTTP, IPs mais ativos, taxa de erro
por IP e um "score de suspeita" por IP — a ponte para o passo 3
(detecção de anomalias com machine learning).

Uso:
    python3 analise_pandas.py exemplo-acesso.log
    python3 analise_pandas.py acesso.log --graficos graficos/

Dependências: pandas e matplotlib (pip install pandas matplotlib).
"""

import argparse
import sys
from pathlib import Path
from urllib.parse import unquote

import pandas as pd

from analisador_logs import PADROES_ATAQUE, SCANNERS, ler_log


def log_para_dataframe(texto: str) -> pd.DataFrame:
    """Cada requisição do log vira uma linha da tabela."""
    registros, _ = ler_log(texto)
    df = pd.DataFrame([{
        "ip": r.ip,
        "momento": r.momento,
        "metodo": r.metodo,
        "caminho": r.caminho,
        "status": r.status,
        "agente": r.agente,
    } for r in registros])
    if df.empty:
        return df
    df["momento"] = pd.to_datetime(df["momento"], utc=True).dt.tz_convert(
        "America/Sao_Paulo")
    df["hora"] = df["momento"].dt.hour
    df["erro"] = df["status"] >= 400
    df["falha_login"] = (df["caminho"].str.contains("login", case=False)
                         & df["status"].isin([401, 403]))
    df["padrao_ataque"] = df["caminho"].map(
        lambda c: any(p.search(unquote(c)) for _, p in PADROES_ATAQUE))
    df["scanner"] = df["agente"].str.lower().map(
        lambda a: any(s in a for s in SCANNERS))
    return df


def score_suspeita(df: pd.DataFrame) -> pd.DataFrame:
    """
    Uma linha por IP, com as características (features) do comportamento.
    É exatamente o tipo de tabela que um modelo de machine learning usa
    no passo 3 — aqui o score é uma soma ponderada simples e explicável.
    """
    por_ip = df.groupby("ip").agg(
        requisicoes=("status", "size"),
        erros=("erro", "sum"),
        falhas_login=("falha_login", "sum"),
        ataques=("padrao_ataque", "sum"),
        scanner=("scanner", "any"),
        caminhos_unicos=("caminho", "nunique"),
    )
    por_ip["taxa_erro"] = (por_ip["erros"] / por_ip["requisicoes"]).round(2)
    por_ip["score"] = (
        por_ip["falhas_login"] * 3
        + por_ip["ataques"] * 5
        + por_ip["scanner"] * 10
        + (por_ip["taxa_erro"] * 10).round()
    ).astype(int)
    return por_ip.sort_values("score", ascending=False)


def imprimir_analise(df: pd.DataFrame, suspeitos: pd.DataFrame) -> None:
    print("=" * 62)
    print("  ANÁLISE DE LOGS COM PANDAS — PASSO 2")
    print("=" * 62)
    print(f"Requisições: {len(df)} | IPs únicos: {df['ip'].nunique()} | "
          f"período: {df['momento'].min()} até {df['momento'].max()}")

    print("\nTráfego por hora:")
    print(df.groupby("hora").size().to_string())

    print("\nCódigos HTTP:")
    print(df["status"].value_counts().sort_index().to_string())

    print("\nMétodos:")
    print(df["metodo"].value_counts().to_string())

    print("\nPáginas mais acessadas:")
    print(df["caminho"].value_counts().head(5).to_string())

    print("\nScore de suspeita por IP (maior = mais suspeito):")
    print(suspeitos.to_string())

    perigosos = suspeitos[suspeitos["score"] >= 20]
    if not perigosos.empty:
        print(f"\n⚠️  {len(perigosos)} IP(s) com score >= 20 — candidatos a bloqueio:")
        for ip, linha in perigosos.iterrows():
            print(f"   {ip}: score {linha['score']} "
                  f"({linha['falhas_login']} falhas de login, "
                  f"{linha['ataques']} padrões de ataque, "
                  f"taxa de erro {linha['taxa_erro']:.0%})")
    else:
        print("\nNenhum IP com score de suspeita alto. ✅")


def salvar_graficos(df: pd.DataFrame, pasta: Path) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    pasta.mkdir(parents=True, exist_ok=True)
    arquivos = []

    # 1) Requisições por hora
    por_hora = df.groupby("hora").size()
    fig, ax = plt.subplots(figsize=(8, 4))
    por_hora.plot(kind="bar", ax=ax, color="#7b2d4e")
    ax.set_title("Requisições por hora")
    ax.set_xlabel("Hora do dia")
    ax.set_ylabel("Requisições")
    fig.tight_layout()
    caminho = pasta / "requisicoes-por-hora.png"
    fig.savefig(caminho, dpi=120)
    plt.close(fig)
    arquivos.append(caminho)

    # 2) Códigos HTTP
    por_status = df["status"].value_counts().sort_index()
    fig, ax = plt.subplots(figsize=(8, 4))
    por_status.plot(kind="bar", ax=ax, color="#2d5a7b")
    ax.set_title("Respostas por código HTTP")
    ax.set_xlabel("Código HTTP")
    ax.set_ylabel("Respostas")
    fig.tight_layout()
    caminho = pasta / "codigos-http.png"
    fig.savefig(caminho, dpi=120)
    plt.close(fig)
    arquivos.append(caminho)

    # 3) Top IPs
    top_ips = df["ip"].value_counts().head(8)
    fig, ax = plt.subplots(figsize=(8, 4))
    top_ips.plot(kind="barh", ax=ax, color="#4e7b2d")
    ax.set_title("IPs que mais acessaram")
    ax.set_xlabel("Requisições")
    fig.tight_layout()
    caminho = pasta / "top-ips.png"
    fig.savefig(caminho, dpi=120)
    plt.close(fig)
    arquivos.append(caminho)

    return arquivos


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Análise de logs com pandas")
    parser.add_argument("arquivo", help="arquivo de log (Apache/Nginx)")
    parser.add_argument("--graficos", metavar="PASTA",
                        help="salva gráficos PNG nesta pasta")
    parser.add_argument("--csv", metavar="SAIDA",
                        help="salva a tabela de score por IP em CSV")
    args = parser.parse_args(argv)

    caminho = Path(args.arquivo)
    if not caminho.exists():
        print(f"Erro: arquivo não encontrado: {caminho}", file=sys.stderr)
        return 2

    df = log_para_dataframe(caminho.read_text(encoding="utf-8", errors="replace"))
    if df.empty:
        print("Nenhuma linha de log reconhecida.", file=sys.stderr)
        return 1

    suspeitos = score_suspeita(df)
    imprimir_analise(df, suspeitos)

    if args.csv:
        suspeitos.to_csv(args.csv)
        print(f"\nTabela de suspeitos salva em {args.csv}")
    if args.graficos:
        for arquivo in salvar_graficos(df, Path(args.graficos)):
            print(f"Gráfico salvo: {arquivo}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
