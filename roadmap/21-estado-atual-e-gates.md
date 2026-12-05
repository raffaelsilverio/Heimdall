# Estado atual e gates

Este documento descreve o estado de implementação conhecido e os critérios de aceite que qualquer fase deve cumprir.

**Não é um roadmap paralelo.** O roadmap oficial está em `17-roadmap-de-fases.md`; este ficheiro existe para que as fases não repitam trabalho já feito e para que as fronteiras de segurança não se percam.

**Última revisão do estado:** 2026-11-24.

## Modelo de operação

O Heimdall corre como serviço agendado, não como agente sem supervisão:

- A descoberta, a triagem e a correlação podem ser autónomas.
- As ações são limitadas por política, consentimento, budgets e quotas.
- A confirmação de vulnerabilidades e a submissão de relatórios são humanas.

O daemon é o processo principal; a CLI serve para operação e o Discord para supervisão. O deploy está descrito em `23-operacao-e-deploy.md`.

## Implementado

- Fase 1 (Core e Providers) concluída: CLI Cobra, configuração e logging validados, e providers OpenAI/OpenCode Zen atrás de `providers.Provider`; planner e executor não dependem de implementações concretas.
- Configuração resolvida por precedência flag > ambiente > `<home>/config.yaml` > defaults, com validação fail-closed de provider e logging; API keys continuam apenas no ambiente.
- Logger `slog` global configurável por `--log-level`/`--log-format` (`text` ou `json`), partilhado por CLI, daemon e scheduler.
- Providers OpenAI e OpenCode Zen com timeout por pedido configurável (`1s`–`10m`), rótulos de erro por provider e erros sentinela para auth, rate limit, 5xx, timeout e resposta inválida.
- `SIGINT`/`SIGTERM` cancelam toda a CLI; action runs e cycle jobs em curso são fechados como `failed` com uma janela de persistência não cancelável.
- Contexto de conversação limitado por `context_max_bytes` (16 KiB–1 MiB, default 256 KiB), com truncagem determinística dos turnos mais antigos, marcador explícito de omissão e contagens auditadas em log e metadata; system messages e o prompt mais recente nunca são descartados. Não há sumarização por modelo.
- Programas com autorização/expiração, scope tipado, portas, precedência de exclusão, schedules e limites.
- Cada programa tem um request profile revisto (`program request-profile`): `User-Agent` obrigatório e até 16 headers, normalizados e ordenados, aplicados por um middleware único a pedidos HTTP nativos e a todos os estágios que enviam HTTP (web, crawl, ffuf e nuclei). Headers de framing e credenciais (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Authorization`, `Cookie`, etc.), CR/LF, duplicados e valores fora dos limites falham fechados antes de qualquer pedido; os valores nunca são registados. A revisão do perfil acompanha o resultado da ação.
- Cada programa tem uma política de acesso a dados (`program data-access`) limitada a contas de teste e um registo revisto de contas (`program accounts`) com identidade, papel, origem e estado. Apenas referências `env:NAME` são guardadas; valores de credenciais nunca entram no store, na CLI ou nos logs, e revogar uma conta mantém o registo de auditoria. `DataAccessPolicy.AuthorizeTestAccount` é a decisão única para futuras sessões autenticadas.
- Sincronização HackerOne read-only com snapshots, revisão pendente e pausa; a aprovação nunca reativa automaticamente o programa.
- SQLite/FTS com memória estritamente por `program_id`, proveniência e hashes, validade, supersessão, pesquisa/lista/show/archive/restore.
- Resumos locais de runs completos sem evento material e captura automática de até 20 resultados Nuclei completos como `finding_candidate`. Nenhum é promovido automaticamente a achado validado.
- Triagem de eventos separada da fila de ciclos adaptativos, com leases e handoffs determinísticos.
- Política de ação por programa deny-by-default; `agent plan` valida JSON sem executar.
- Decisões de policy explícitas (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`) com nível de impacto (`passive`/`low`/`active`/`high`). Classes exigidas por `ApprovalRequiredClasses` têm de estar também em `AllowedClasses`. Apenas `ALLOW` produz um grant executável.
- Aprovações humanas são single-use e vinculadas por fingerprint SHA-256 ao programa, scope, revisão de policy, estágio, ferramenta, classe, impacto, targets canónicos e budget de requests. Pedidos pendentes, expirados, consumidos, negados, ambíguos ou com fingerprint divergente falham fechado. `agent approvals request` lê o mesmo JSON de `agent plan`, cria pedidos apenas para `REQUIRE_APPROVAL` e nunca executa ferramentas; `approve`/`deny` revalidam a policy atual e o consumo acontece na mesma transação da reserva de budget (`ReserveAgentAction`), com nova validação em `StartAgentAction`.
- `agent propose` envia contexto ao modelo apenas com `--send-context`; memória exige também `--include-memory`.
- Briefings de memória limitados em `run`, `agent propose` e triagem, sempre same-program e freshness-filtered.
- Ledger durável de action runs, reservas idempotentes, budgets de ação/request, revalidação JIT, accounting por tentativa HTTP, recuperação `uncertain`, revisão auditada e resultado estruturado.
- Kill switch global e durável (`system_kill_switch`), independente de programa ou policy: requer operador e motivo, incrementa uma revisão auditável e é idempotente. Enquanto engatado, `CreateAgentActionRun`, `ReserveAgentAction`, `StartAgentAction` e `ConsumeAgentActionRequest` falham com `ErrKillSwitchEngaged`; `ClaimAgentCycleJobs` e `ClaimDueSchedules` não reclamam trabalho; `ValidateRunAuthorization` recusa runs agendados já em lease. A CLI expõe `kill-switch status|engage|release` e uma linha ausente é erro, nunca release implícito.
- Browser worker Python em loopback (`browser/heimdall_browser`): token obrigatório por ambiente, corpos limitados e estritos, sem redirects/query/duplicados/chunked, respostas sem cookies ou tokens, e logs sem headers ou bodies. As sessões são isoladas por par (programa, conta de teste), com uma sessão viva por par, ids UUID e cap configurável. O driver `PlaywrightDriver` é opt-in (`--driver playwright`): cria um contexto Chromium novo por sessão com opções fixas (downloads desativados, sem permissões, sem `storage_state` vindo da rede, sandbox do SO mantida), corre todas as chamadas num único owner thread e falha fechado com `driver_unavailable` quando não está selecionado ou o Chromium não arranca. `internal/browser` implementa o cliente Go estrito e `heimdall browser health` faz o handshake autenticado.
- Dois adapters agentic nativos, ambos sob `native_in_process_metered`: `native_http_probe` faz uma requisição `HEAD` por alvo, não segue redirects e não recolhe corpos; `native_tls_probe` faz um handshake TLS por alvo HTTPS e regista apenas metadados do certificado, sem pedido HTTP nem corpo. O executor selecciona o adapter pelo campo `tool` da proposta (`native_http_probe` quando omitido).
- `agent execute` executa um plano explícito sequencial; `agent cycle` faz planeamento adaptativo síncrono, uma proposta por chamada do modelo, limitado por steps/budgets e com opt-ins separados para egress e requests ativos.
- Consentimento persistente e revisto por programa para ciclos futuros; `agent_cycle_jobs` e worker no daemon processam apenas eventos materiais **novos** criados enquanto o consentimento está habilitado. Há quotas UTC de ciclos e requests reservados, leases e falha fechada sem replay automático.
- Inspeção e revisão de action runs e cycle jobs (`agent action-runs`, `agent action-run`, `agent action-review`, `agent cycle-jobs`, `agent cycle-review`).
- O planner aceita uma lista plana de ações ou um grafo de até 10 tarefas com `depends_on`, valida ids/dependências/ciclos e achata as ações em ordem topológica determinística; a validação de policy regista as tarefas revistas. `agent plan` e `agent execute` aceitam `actions` ou `tasks` (nunca ambos).
- O catálogo agentic é compilado e tipado: `AgentToolSpec` declara versão, estágio, classe (`safe_active`), origem (`compiled`), perfil de isolamento (`native_in_process_metered`), tipos de alvo (`http_url`), regra de scope (`program_active_url`), descrição, limites de targets/requests, schema de argumentos e accounting `one_request_per_target`. O Registry valida todos os campos, rejeita adapters nulos/ids duplicados, expõe `Specs`/`Lookup` e valida o pedido (stage, targets, budget, comprimentos) antes de executar; `AutonomousEligible` torna explícita a combinação exigida para ciclos autónomos. O catálogo default contém `native_http_probe` e `native_tls_probe`. `agent tools [--json]` inspeciona versão, classe, origem, isolamento, scope, limites, accounting e elegibilidade sem DB, provider, rede ou shell.
- O modelo de admissão de subprocessos está documentado em `24-isolamento-e-accounting-de-subprocessos.md`: accounting real debitado antes do envio, egress contido por sandbox e filesystem read-only/efémero. O perfil `subprocess_network_denied` está implementado no núcleo `AgentExecRunner` com sandbox obrigatório, mas nenhum subprocesso está admitido no catálogo; `AgentToolSpec.Validate` rejeita qualquer `isolation` diferente de `native_in_process_metered`.
- Os dry-runs `agent plan` e `agent propose` validam cada grant contra o Registry compilado, para além da policy: ferramenta desconhecida, estágio/classe incompatível, excesso de targets, target acima do limite ou budget insuficiente retiram todos os `authorized_candidate` e marcam o plano como não executável. A mesma verificação (`execution.ValidateGrant`) corre outra vez no executor antes de reservar ou enviar.
- Function Calling nativo é opt-in (`agent propose --tools`): o planner converte apenas specs do Registry compatíveis com a policy em `ToolDefinition`, envia `tools` ao provider, rejeita chamadas não declaradas, ids repetidos e argumentos fora do schema, e converte cada chamada num `ActionProposal` com `scope_hash` e accounting one-request-per-target. `PlanValidation.tool_calls` registra a origem; o planner adaptativo e `agent cycle` continuam em modo texto.
- Cada ação nativa produz `outcomes` normalizados por target e `logs` limitados (início, request, falha/término). A execução preenche `tool_version`/`observed_at`, persiste `profile_version` no `result_json` e aplica truncagem UTF-8-safe com limites de 10 000 outcomes, 2 048 logs e 512 bytes por detalhe. Não são guardados headers, bodies nem credenciais.
- Existe um núcleo de execução controlada Go/Python/Shell (`AgentExecSpec`/`AgentExecRunner`) que implementa o perfil `subprocess_network_denied`: binário absoluto revisto, `argv` fixo e allowlist exata, sem shell nem `-c`/`--command` em interpretadores, ambiente sanitizado, `HOME`/`TMPDIR` no diretório efémero, stdin/stdout/stderr limitados, timeout, process group em Unix, exit code e erros tipados. O sandbox é obrigatório: macOS usa `sandbox-exec` com negação de rede e escritas confinadas; Linux usa `bubblewrap --unshare-net` quando disponível; sem sandbox o runner devolve `ErrAgentExecSandboxUnavailable` e não inicia o processo. Ainda não está registado no catálogo agentic nem exposto ao modelo.

## Limites atuais

- O daemon só executa ciclos quando existe consentimento persistente válido; programas e consentimentos novos ficam desabilitados por omissão. Não há backfill de eventos anteriores ao consentimento.
- As únicas ações agentic são os dois probes nativos (`native_http_probe` e `native_tls_probe`), escolhidos pelo campo `tool` da proposta. Os adaptadores existentes via subprocesso continuam disponíveis nos fluxos normais de recon, mas **não** no executor agentic, porque o tráfego interno não passa pelo meter Go.
- O catálogo agentic é estático: não há carregamento dinâmico nem plugins. Existe um núcleo de execução controlada Go/Python/Shell, mas nenhum subprocesso está registado no catálogo; um novo adapter exige compilação, schema revisto, registo explícito e isolamento/accounting de requests. Os critérios e perfis estão em `24-isolamento-e-accounting-de-subprocessos.md`.
- Os providers não fazem retry automático; 429, 5xx e timeouts são devolvidos ao chamador como erros tipados para decisão explícita.
- A compressão de contexto é determinística (descarte dos turnos mais antigos); não há sumarização por modelo.
- Tool calls nativos produzem apenas uma lista plana de ações; grafos de tarefas com `depends_on` continuam disponíveis apenas no contrato JSON textual. Nenhuma chamada de ferramenta é executada por `agent propose`.
- Os logs de resultado das ações são eventos sintéticos do adapter, não stdout/stderr de subprocessos. O núcleo de execução controlada captura stdout/stderr com caps e exit code e implementa o isolamento de egress/filesystem do perfil `subprocess_network_denied`, mas ainda não há adapter de subprocesso nem accounting de requests para subprocessos; os únicos adapters executáveis continuam a ser os probes HTTP e TLS nativos.
- Browser Manager no core: `AuthorizeBrowserSession` exige programa ativo e não expirado, scope hash recalculado, conta de teste registada e admitida pela data-access policy, ausência de sessão aberta para o par e kill switch released. As sessões são auditadas em `browser_sessions` apenas com metadados; abrir chama o worker depois da autorização e fechar é sempre permitido. A CLI expõe `browser session open|list|navigate|act|inspect|inspect-js|close`. `AuthorizeBrowserNavigation` revalida a cadeia completa antes de cada navegação (incluindo revisão da data-access e scope inalterados desde a abertura) e recusa alvos fora do scope ativo; `AuthorizeBrowserAction`, `AuthorizeBrowserInspection` e `AuthorizeJavaScriptInspection` revalidam a mesma cadeia antes de cada clique/preenchimento/submissão, de cada snapshot DOM e de cada snapshot JavaScript/storage, sem persistir o selector nem o valor preenchido. Se o browser terminar num URL fora do scope, a sessão no worker e o registo durável são fechados.
- O browser worker existe em loopback com isolamento por par (programa, conta de teste), protocolo estrito e logs sem segredos, e o driver Playwright/Chromium opt-in cria contextos isolados com opções fixas e owner thread dedicado. O `request_profile` obrigatório do programa (`user_agent` + headers) é validado em ambos os lados e aplicado ao contexto via `user_agent`/`extra_http_headers`, sem ser devolvido em metadados nem escrito nos logs. O Network Observer regista até 64 observações secret-free por navegação (método, URL sem query/fragmento/userinfo, status, indicador de redirect e bloqueio); headers, cookies e corpos nunca são guardados, e o cliente Go valida forma, limites e campos estritos. O `egress_scope` obrigatório transporta o scope ativo normalizado e o worker instala um route guard que aborta subresources cross-origin e redirects fora do scope antes de qualquer tráfego, bloqueia service workers e devolve `412 egress_blocked` se a navegação principal ou um redirect for bloqueado; o core fecha então o contexto e a sessão durável. O smoke test real com Playwright 1.49.0 e Chromium 131 passou (health, open, duplicate, get, navigate local, observações da navegação principal sem a query string, bloqueio de um script fora do scope, headers observados na página, close, logs sem a query string, saída limpa). O Navigation Engine cobre também `POST /v1/sessions/{id}/act` para `click`, `fill` e `submit`: o corpo é estrito por ação, o selector e o valor de `fill` são validados como ASCII imprimível (1–512 e ≤1024 bytes), o valor nunca é devolvido, registado ou persistido, `submit` resolve um `<form>` e usa `requestSubmit()`, e qualquer navegação desencadeada passa pelo mesmo route guard; uma página `about:blank` falha com `422 action_failed`, uma página atual fora do scope ou um bloqueio de egress devolve `412 egress_blocked` e fecha a sessão. O DOM Inspector expõe `GET /v1/sessions/{id}/dom` com um snapshot estrutural e bounded: URL sanitizado, contagem de elementos, formulários e campos (nome, tipo, `required`, `disabled`, `autocomplete`), controlos interativos e links com URL sanitizado. Nunca devolve texto, valores, placeholders, labels, cookies, storage, headers ou atributos arbitrários; os limites são 8 formulários, 32 campos por formulário e 64 controlos, com `truncated` quando algum é atingido. `about:blank` devolve `422 inspection_failed`; uma página fora do scope ou que saia do scope durante a inspeção devolve `412 egress_blocked` e fecha a sessão. O JavaScript Inspector expõe `GET /v1/sessions/{id}/js` com erros não capturados e `console.error` reduzidos imediatamente a SHA-256 (mensagem e stack nunca são guardadas nem devolvidas), nome da classe, origem sanitizada e linha/coluna; devolve ainda chaves de `localStorage`/`sessionStorage` (nunca valores), inventário de scripts com `src` sanitizado, `type` e `inline`, e a contagem de elementos com handlers inline. Os limites são 32 issues, 32 scripts, 64 chaves por storage e 5000 elementos varridos, com `truncated` quando algum cap é atingido; `about:blank` devolve `422 inspection_failed` e uma fuga de scope devolve `412 egress_blocked`. Lacuna conhecida: handshakes WebSocket (`ws://`/`wss://`) ainda não são interceptados pelo route guard HTTP e ficam fora da garantia de contenção atual. Ainda faltam observação de alterações de UI, Evidence Collector e autenticação/login com credenciais de teste; o driver default continua a falhar fechado e nenhuma sessão de browser é criada sem `--driver playwright`.
- Não há modo de edição de repositório, sandbox de código, workflow de findings reproduzidos/validados nem submissão de reports.
- `finding_candidate` é uma deteção de scanner, não prova de vulnerabilidade. A memória nunca autoriza ações.

## Gates globais

Nenhuma fase é considerada concluída sem provar:

- Zero ação sem autorização atual.
- Zero memória factual partilhada entre programas ou workspaces.
- Zero execução de adapters não registados.
- A memória funciona sem LLM, é recuperada apenas pelo mesmo programa/workspace e cada nota factual aponta para uma fonte ou é explicitamente marcada como anotação do operador.
- Cada request é debitado no ledger antes do envio; consentimento, policy revision, autorização e scope são revalidados; um crash nunca causa replay silencioso; o daemon permanece deny-by-default.
- Nenhuma saída de Nuclei ou LLM é `VALIDATED` sem reprodução/evidência; o relatório exportado é rastreável e não contém segredos, cookies ou tráfego bruto por omissão.
- Testes offline/loopback cobrem scope positivo e negativo, exclusões, portas, redirects, limites, expiração, revogação, timeout, falha de provider e persistência de evidência.
- Nenhum shell/script arbitrário ou adapter fora do catálogo revisto.

## Gates por área

| Área | Gate |
|---|---|
| Autorização e scope | Zero request quando a autorização expirou, o programa pausou, o scope/source mudou, a revisão está pendente, o consentimento expirou/revogou, o budget acabou ou o kill switch está engatado |
| Memória | Zero cross-program/cross-workspace em fila, prompt, busca, artefacto e exportação |
| Execução | Cada request ligado a policy revision, programa, scope, run, action e adapter |
| Findings | `candidate`, `reproduced` e `validated` são estados distintos e auditáveis; o LLM não inventa evidência |
| Reporting | Alegações referenciam evidência existente; submissão é um passo humano confirmado |
| Workspace | Repositórios de laboratório validam path traversal, symlinks, exposição de secrets, patch incorreto, comando fora da allowlist, execução sem aprovação e isolamento entre workspaces |

## Gates operacionais

- Um restart não duplica efeitos externos nem perde jobs.
- O restore de um backup foi ensaiado.
- A migração tem rollback documentado.
- A toolchain está fixada e é verificável.
- O disco tem quota e retenção.
- Existe alerta para daemon parado e dead-man's switch.
- Os segredos são rotáveis sem reconstruir a imagem.
- O browser worker está isolado e sem acesso ao host.

## Como usar este documento

- Antes de iniciar uma fase, verificar se parte do trabalho já existe.
- Antes de fechar uma fase, verificar os gates aplicáveis.
- Se o estado do código divergir deste documento, atualizar o documento em vez de assumir que o roadmap está errado.
- Os gates são cumulativos: uma fase nova não pode quebrar um gate de uma fase anterior.
