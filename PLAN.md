src/index.ts используется один и тот же каркас:

define({ id, effect: Effect.fn(...) }) из @opencode/plugin/effect/plugin
ctx.tool.transform((editor) => editor.add({ name, description, input, output, execute }))
ctx.session.hook("context", ...) — короткий системный промпт, когда и как вызывать тул.
Запись находок в ~/.fuckcode/pentest-evidence/evidence.db (таблица findings), чтобы всё сразу появлялось в /findings и report_gen.

pd-recon (subfinder → httpx → nuclei)

Промпт:


  

  

For initial black-box domain reconnaissance, call pd_recon(domain) instead of chaining subfinder, httpx, and nuclei manually in shell. It discovers subdomains, probes live HTTP services, runs nuclei templates, and records results into evidence.db.


  

Что внутри:


  

  
Параметры: { domain: string, severity?: string, templates?: string, rateLimit?: number } (rateLimit по умолчанию 50, чтобы не положить цель).

  
Проверка pentest.scope: домен обязан матчить разрешённый scope (если нет — немедленный отказ, без запуска бинарников).

  
Пайплайн из 3 шагов во временной директории (через pentest_shell / sandbox или напрямую):
  
  

  
subfinder -d <domain> -silent -o subs.txt

  
httpx -l subs.txt -silent -json -o live.json (если задан pentest.proxy — -http-proxy <proxy>)

  
nuclei -l live_urls.txt -severity <severity> -rl <rateLimit> -jsonl -o nuclei.jsonl (с -proxy <proxy>, если задан)

  

  
Парсинг nuclei.jsonl через логику, как в nuclei.ts, и запись в evidence.db.

  

Как работает на деле:


  

  
Пользователь добавляет target.com в /scope и пишет: «Сделай первичный рекон target.com».

  
Агент делает один вызов pd_recon({ domain: "target.com" }).

  
На выходе получает компактную таблицу: сколько поддоменов найдено, список живых URL со статусами/заголовками/технологиями и все сработавшие шаблоны nuclei. Всё уже лежит в /findings.

Как работает на деле:


  

  
Внутренняя сеть, в /scope добавлена подсеть 10.10.0.0/24.

  
Агент вызывает nxc_run({ protocol: "smb", target: "10.10.0.0/24" }).

  
Сразу получает структурированный список хостов без SMB signing, доступных шар и валидных кредов — всё автоматически попадает в evidence.db и отчёт report_gen.
