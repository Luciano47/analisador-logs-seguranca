# Analisador de Logs de Segurança

Trilha **segurança de dados + ciência de dados**: ler dados de acesso
(logs de servidor) e transformar em inteligência de segurança —
quem atacou, como, e quando. O projeto evolui em 3 passos:

| Passo | Arquivo | O que faz |
|---|---|---|
| 1 | `analisador_logs.py` | Detecta ataques por regras (só biblioteca padrão) |
| 2 | `analise_pandas.py` | Análise de dados com pandas + gráficos + score por IP |
| 3 | `deteccao_anomalias.py` | Machine learning: Isolation Forest do zero |

## Passo 1 — Detecção por regras

Detecta força bruta em login, SQL Injection, XSS, path traversal,
execução de comando, busca por arquivos sensíveis (`.env`, `.git/`…),
varredura de 404 e scanners conhecidos (sqlmap, Nikto…) — inclusive
ataques codificados na URL (`%20UNION%20SELECT`).

```bash
python3 analisador_logs.py --exemplo                 # log de teste
python3 analisador_logs.py acesso.log                # log de verdade
python3 analisador_logs.py acesso.log --json relatorio.json
```

Sem dependências: só Python 3.10+. Código de saída: `0` = limpo,
`1` = achados, `2` = erro — dá pra usar em automação e alertas.

## Passo 2 — Ciência de dados com pandas

Transforma o log numa tabela (DataFrame) e responde com dados:
tráfego por hora, códigos HTTP, páginas mais acessadas e um
**score de suspeita por IP** (falhas de login, padrões de ataque,
taxa de erro). Gera gráficos PNG e exporta a tabela em CSV.

```bash
pip install pandas matplotlib
python3 analise_pandas.py exemplo-acesso.log --graficos graficos/ --csv suspeitos.csv
```

## Passo 3 — Detecção de anomalias (machine learning)

**Isolation Forest implementado do zero** com numpy: comportamento
normal é difícil de isolar (muitos cortes aleatórios); atacante é
isolado com poucos cortes. Cada IP recebe um score de anomalia
entre 0 e 1, aprendido dos dados — sem regras escritas à mão.

```bash
pip install pandas numpy
python3 deteccao_anomalias.py                 # teste: 120 visitantes + 8 atacantes simulados
python3 deteccao_anomalias.py acesso.log      # log de verdade
```

No teste simulado, o modelo detectou **8 de 8 atacantes, com
0 falsos alarmes** (precisão e revocação de 100%).

## Próximos passos da trilha

1. **scikit-learn** — comparar o Isolation Forest do zero com o da biblioteca
2. **Séries temporais** — detectar picos de tráfego/ataque ao longo do dia
3. **Classificação supervisionada** — treinar com logs rotulados
   (normal x ataque) e medir precisão/revocação
4. **Alertas automáticos** — rodar agendado e avisar no WhatsApp/e-mail
