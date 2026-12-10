#!/usr/bin/env python3
"""
Passo 3 da trilha: detecção de anomalias com machine learning.

Usa o algoritmo Isolation Forest (floresta de isolamento) implementado
do zero com numpy — sem depender do scikit-learn, para você enxergar
como o modelo funciona por dentro.

A ideia: um comportamento normal é difícil de isolar (precisa de muitos
cortes aleatórios para separá-lo do resto); um comportamento anômalo
(atacante) é isolado com poucos cortes. Quanto menor o caminho médio
nas árvores, mais anômalo o IP.

Uso:
    python3 deteccao_anomalias.py                  # teste com dados simulados
    python3 deteccao_anomalias.py acesso.log       # analisa um log real

Dependências: pandas e numpy (pip install pandas numpy).
"""

import argparse
import math
import random
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from analise_pandas import log_para_dataframe, score_suspeita

FEATURES = ["requisicoes", "erros", "falhas_login", "ataques",
            "caminhos_unicos", "taxa_erro"]


# ----------------------------------------------------------------------
# Isolation Forest do zero
# ----------------------------------------------------------------------

def _c(n: int) -> float:
    """Comprimento médio de caminho esperado numa árvore com n pontos."""
    if n <= 1:
        return 0.0
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n


class _No:
    __slots__ = ("feature", "corte", "esquerda", "direita", "tamanho")

    def __init__(self, tamanho):
        self.tamanho = tamanho
        self.feature = None
        self.corte = None
        self.esquerda = None
        self.direita = None


def _construir_arvore(X: np.ndarray, altura: int, limite: int,
                      rng: random.Random) -> _No:
    no = _No(len(X))
    if len(X) <= 1 or altura >= limite:
        return no
    # escolhe uma característica com variação e um corte aleatório nela
    candidatas = [j for j in range(X.shape[1]) if X[:, j].min() < X[:, j].max()]
    if not candidatas:
        return no
    j = rng.choice(candidatas)
    corte = rng.uniform(X[:, j].min(), X[:, j].max())
    mascara = X[:, j] < corte
    if mascara.all() or not mascara.any():
        return no
    no.feature, no.corte = j, corte
    no.esquerda = _construir_arvore(X[mascara], altura + 1, limite, rng)
    no.direita = _construir_arvore(X[~mascara], altura + 1, limite, rng)
    return no


def _caminho(no: _No, x: np.ndarray, altura: int = 0) -> float:
    if no.feature is None:
        return altura + _c(no.tamanho)
    if x[no.feature] < no.corte:
        return _caminho(no.esquerda, x, altura + 1)
    return _caminho(no.direita, x, altura + 1)


class IsolationForest:
    """Floresta de isolamento: score perto de 1 = anômalo, 0.5 = normal."""

    def __init__(self, n_arvores: int = 100, amostra: int = 64, semente: int = 42):
        self.n_arvores = n_arvores
        self.amostra = amostra
        self.semente = semente
        self.arvores: list[_No] = []
        self._n = 0

    def treinar(self, X: np.ndarray) -> "IsolationForest":
        rng = random.Random(self.semente)
        self._n = min(self.amostra, len(X))
        limite = math.ceil(math.log2(max(self._n, 2)))
        self.arvores = []
        for _ in range(self.n_arvores):
            indices = rng.sample(range(len(X)), self._n)
            self.arvores.append(_construir_arvore(X[indices], 0, limite, rng))
        return self

    def scores(self, X: np.ndarray) -> np.ndarray:
        """Score de anomalia de cada linha, entre 0 e 1."""
        resultado = []
        for x in X:
            medio = np.mean([_caminho(a, x) for a in self.arvores])
            resultado.append(2 ** (-medio / _c(self._n)))
        return np.array(resultado)


# ----------------------------------------------------------------------
# Dados simulados para treinar/testar (visitantes normais + atacantes)
# ----------------------------------------------------------------------

def gerar_ips_simulados(n_normais: int = 120, n_atacantes: int = 8,
                        semente: int = 7) -> pd.DataFrame:
    rng = np.random.default_rng(semente)
    linhas = []
    for i in range(n_normais):
        req = int(rng.integers(1, 40))
        erros = int(rng.binomial(req, 0.03))
        linhas.append({
            "ip": f"189.40.{i // 250}.{i % 250 + 1}",
            "requisicoes": req, "erros": erros,
            "falhas_login": int(rng.binomial(2, 0.1)),
            "ataques": 0,
            "caminhos_unicos": int(rng.integers(1, max(2, req // 2))),
            "taxa_erro": round(erros / req, 2),
            "atacante_real": False,
        })
    for i in range(n_atacantes):
        req = int(rng.integers(30, 200))
        erros = int(req * rng.uniform(0.5, 1.0))
        linhas.append({
            "ip": f"45.155.204.{10 + i}",
            "requisicoes": req, "erros": erros,
            "falhas_login": int(rng.integers(0, 60)),
            "ataques": int(rng.integers(1, 15)),
            "caminhos_unicos": int(rng.integers(5, 60)),
            "taxa_erro": round(erros / req, 2),
            "atacante_real": True,
        })
    return pd.DataFrame(linhas).set_index("ip")


def avaliar(tabela: pd.DataFrame, limiar: float = 0.60) -> None:
    """Compara o que o modelo flagrou com quem era atacante de verdade."""
    flagrados = tabela["score_ml"] >= limiar
    reais = tabela["atacante_real"]
    tp = int((flagrados & reais).sum())
    fp = int((flagrados & ~reais).sum())
    fn = int((~flagrados & reais).sum())
    precisao = tp / (tp + fp) if tp + fp else 0
    revocacao = tp / (tp + fn) if tp + fn else 0
    print(f"\nAvaliação (limiar {limiar}):")
    print(f"  Atacantes detectados : {tp} de {int(reais.sum())}")
    print(f"  Falsos alarmes       : {fp} visitante(s) normal(is) flagrado(s)")
    print(f"  Precisão             : {precisao:.0%}")
    print(f"  Revocação (recall)   : {revocacao:.0%}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Detecção de anomalias em logs")
    parser.add_argument("arquivo", nargs="?",
                        help="log real (Apache/Nginx); sem arquivo, usa dados simulados")
    parser.add_argument("--limiar", type=float, default=0.60,
                        help="score mínimo para flagrar um IP (padrão: 0.60)")
    args = parser.parse_args(argv)

    if args.arquivo:
        caminho = Path(args.arquivo)
        if not caminho.exists():
            print(f"Erro: arquivo não encontrado: {caminho}", file=sys.stderr)
            return 2
        df = log_para_dataframe(
            caminho.read_text(encoding="utf-8", errors="replace"))
        if df.empty:
            print("Nenhuma linha de log reconhecida.", file=sys.stderr)
            return 1
        tabela = score_suspeita(df)
        tabela["atacante_real"] = False  # num log real, ninguém sabe a verdade
        simulado = False
    else:
        tabela = gerar_ips_simulados()
        simulado = True

    X = tabela[FEATURES].to_numpy(dtype=float)
    modelo = IsolationForest(n_arvores=100).treinar(X)
    tabela["score_ml"] = modelo.scores(X).round(3)
    tabela = tabela.sort_values("score_ml", ascending=False)

    print("=" * 62)
    print("  DETECÇÃO DE ANOMALIAS — ISOLATION FOREST (PASSO 3)")
    print("=" * 62)
    print(f"IPs analisados: {len(tabela)}"
          + (" (dados simulados: visitantes + atacantes)" if simulado else ""))
    print("\nIPs mais anômalos:")
    colunas = FEATURES + ["score_ml"] + (["atacante_real"] if simulado else [])
    print(tabela[colunas].head(12).to_string())

    flagrados = tabela[tabela["score_ml"] >= args.limiar]
    print(f"\n⚠️  {len(flagrados)} IP(s) acima do limiar {args.limiar}: "
          + (", ".join(flagrados.index) if len(flagrados) else "nenhum"))
    if simulado:
        avaliar(tabela, args.limiar)
    return 0


if __name__ == "__main__":
    sys.exit(main())
