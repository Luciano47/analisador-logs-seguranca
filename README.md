# Analisador de Logs de Segurança

Primeiro projeto da trilha **segurança de dados + ciência de dados**:
ler dados de acesso (logs de servidor) e transformar em inteligência
de segurança — quem atacou, como, e quando.

## O que ele detecta

- **Força bruta** — muitas tentativas de login recusadas (401/403) do mesmo IP
- **SQL Injection, XSS, path traversal e execução de comando** na URL
  (inclusive codificados, ex.: `%20UNION%20SELECT`)
- **Busca por arquivos sensíveis** — `.env`, `.git/`, `wp-config.php`…
- **Varredura** — muitos 404 do mesmo IP procurando páginas
- **Scanners conhecidos** — sqlmap, Nikto, nmap, hydra… no User-Agent

E resume os dados: total de requisições, IPs únicos, códigos HTTP,
IPs que mais acessaram e gráfico de requisições por hora.

## Como usar

```bash
# testar com o log de exemplo (tráfego normal + ataques simulados)
python3 analisador_logs.py --exemplo

# analisar um log de verdade (formato combinado Apache/Nginx)
python3 analisador_logs.py acesso.log

# salvar o relatório em JSON (pra analisar depois com pandas etc.)
python3 analisador_logs.py acesso.log --json relatorio.json
```

Sem dependências: só Python 3.10+.

Código de saída: `0` = nenhum achado, `1` = achados encontrados,
`2` = erro de uso/arquivo — dá pra usar em automação e alertas.

## Próximos passos da trilha

1. **pandas** — analisar o JSON/CSV gerado: agrupar, filtrar, estatísticas
2. **Gráficos** — matplotlib: ataques por hora, por país, por tipo
3. **Detecção de anomalia** — estatística simples: IP com comportamento
   muito fora do padrão dos demais
4. **Machine learning** — classificador que aprende o que é tráfego
   normal e sinaliza o resto
