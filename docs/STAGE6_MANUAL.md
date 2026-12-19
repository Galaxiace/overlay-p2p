# Этап 6: масштабирование и отказные сценарии

Сценарий `scale_experiment.py` автоматически поднимает две локальные TLS-сети: `star` и `ring`. В каждой сети работают 15 логических узлов с отдельными ключами, таблицами маршрутизации, DHT-хранилищами и журналами. Порты выбираются операционной системой; адреса сохраняются в экспортах. Узлы работают в одном процессе-оркестраторе, но обслуживают соединения на независимых TCP/TLS-портах.

Для каждой схемы выполняются 30 многошаговых поисков живых узлов, цели которых не присутствуют в таблице маршрутизации инициатора до запроса. Затем проверяются репликация записи, отказ одного из хранителей, удаление недоступного кандидата lookup и `FIND_NODE`/`FIND_VALUE` после отключения seed. Отказ ретранслятора туннеля запускается тем же проверочным сценарием этапа 5.

## Запуск в Windows PowerShell

Откройте PowerShell в корневой папке `C:\PyCharm\overlay_p2p_coursework_scaffold` и выполните:

```powershell
.\run.bat -m pip install -r requirements-dev.txt
.\run.bat -m compileall -q src tests peer_demo.py lookup_experiment.py tunnel_experiment.py scale_experiment.py
.\run.bat -m pytest -q
.\run.bat scale_experiment.py --state-dir .state\stage6 --output-dir results\stage6 --seed 6012026
```

Успешный запуск завершается сообщениями о 15 узлах в каждой схеме, `FIND_NODE 30/30`, 30 многошаговых поисках, найденной записи после отказа хранителя и восстановлении туннеля после отказа relay.

## Что проверить в результатах

В `results\stage6` создаются:

- `star\config.json` и `ring\config.json` — параметры стенда и схемы соединений;
- `star\routing\node-00.json` … `node-14.json` и такие же файлы для `ring` — снимки k-bucket каждого узла;
- `star\routing-density.json` и `ring\routing-density.json` — автоматическая проверка, что минимум 80% узлов знают меньше `N-1` контактов;
- `star\lookups.csv` и `ring\lookups.csv` — 30 строк метрик в каждой схеме;
- `star\traces` и `ring\traces` — подробные JSON-трассы поиска с итерациями, NodeID инициатора, промежуточного узла и цели;
- `star\failures.json` и `ring\failures.json` — подтверждение отказа хранителя, кандидата и продолжения поиска после отключения seed;
- `relay-failure.log` — журнал остановки relay и автоматического восстановления туннеля;
- `stage6-summary.json` — сводные показатели двух схем.

В `results\stage6\star\failures.json` и `results\stage6\ring\failures.json` значения `find_node_without_seed` и `find_value_without_seed` должны быть `true`; для поиска должны использоваться RPC. В CSV проверьте `target_known_before_lookup=False`, `target_found=True`, `rpc_count >= 2`, пустой `errors`. В `routing-density.json` значение `non_degenerate` должно быть `true`.

Файлы ключей и локальных баз создаются в `.state\stage6`; они нужны для повторного запуска и не являются результатами измерений. Для чистого нового прогона используйте новое имя каталогов `--state-dir` и `--output-dir`.


## Четыре схемы, N=21, k=4

В PowerShell из корня проекта:
```powershell
$env:OVERLAY_N='21'
try { .\run.bat scale_experiment.py --state-dir .state\large --output-dir results\large --seed 6012026 } finally { Remove-Item Env:OVERLAY_N }
```

Файлы config/{star,ring,tree,multi-seed}-21.json задают соседей по индексу узла. Для базового опыта используются star-15 и ring-15. Ключи участников совпадают между схемами одного повторения для парного сравнения; внутри каждой сети они различны. Адреса и порты назначаются заново. Контроллер выбирает неизвестную цель по снимкам, но передаёт только её ID и входной контакт. Условие успеха: посредник сообщил контакт, сама цель ответила по TLS. В traces сравните initial, referrals и iterations. Отказы разделены перезапуском остановленного узла; failures.json содержит снимки до поиска, ID отказавшего и ответивших. После остановки seed обе операции используют накопленные таблицы. Для чтения выбраны узлы без локальной записи, адреса хранителей не передаются.
