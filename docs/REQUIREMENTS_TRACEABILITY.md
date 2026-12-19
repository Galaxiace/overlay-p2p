# Матрица прослеживаемости

Матрица связывает ключевые требования с реализацией, автоматической проверкой и результатом, который можно предъявить. Итоговый тестовый комплект запускается одной командой: `.\run.bat -m pytest -q`.

| Требование | Реализация | Проверка | Результат/артефакт |
|---|---|---|---|
| E1: TCP-фреймирование, обработка фрагментов и нескольких кадров | `src/overlay_node/transport/frame.py`, `transport/tcp.py` | `tests/test_frame.py::test_decoder_handles_100_frames_with_random_tcp_fragmentation`, `test_decoder_returns_multiple_frames_in_one_feed`; `tests/test_tcp_transport.py` | Вывод `pytest`; ручной PING/PONG в `USERGUIDE.md` |
| E1-3: несколько RPC в одном соединении | `src/overlay_node/rpc.py`, `secure_session.py` | `tests/test_find_node_rpc.py::test_persistent_tls_connection_carries_multiple_rpc_requests`, `test_persistent_tls_connection_closes_after_configured_idle_timeout` | Команда `session-ping` и журнал сервера; `docs/STAGE5_MANUAL.md` |
| E2: идентичность, XOR-маршрутизация и итеративный поиск неизвестной цели | `identity.py`, `routing.py`, `lookup.py`, `rpc.py` | `tests/test_identity.py`, `tests/test_routing.py`, `tests/test_iterative_lookup.py::test_iterative_lookup_finds_target_through_intermediate_peer`, `tests/test_lookup_experiment.py::test_lookup_experiment_finds_live_targets_unknown_to_empty_initiator` | `results/lookup_experiment.csv`; `docs/STAGE6_MANUAL.md` |
| E3: подписанная DHT-запись, TTL, версия и репликация | `records.py`, `dht_store.py`, `dht.py` | `tests/test_records.py`, `tests/test_dht_integration.py::test_replicated_record_is_found_after_one_holder_stops` | DHT CSV/JSON в `results/stage6`; сохранённая версия записи |
| E4: TLS 1.3 mTLS, привязка сертификата и защита от replay | `secure_session.py`, `rpc.py`, `dht_store.py` | `tests/test_secure_session.py`, `tests/test_find_node_rpc.py::test_authenticated_request_replay_is_rejected_after_server_restart`, `tests/test_records.py::test_store_request_id_replay_is_rejected_after_store_restart` | TLS-журналы и pcap согласно `docs/PCAP_CAPTURE.md` |
| E5: многохоповый туннель, E2E-шифрование, дедупликация и failover | `tunnel.py`, `tunnel_runtime.py`, `tunnel_experiment.py` | `tests/test_tunnel.py::test_stage5_network_demo_builds_relays_encrypts_deduplicates_and_recovers` | Журнал туннеля, pcap и ручная процедура `docs/STAGE5_MANUAL.md` |
| E6: две топологии и отказные сценарии | `scale_experiment.py`, `lookup.py`, `dht.py` | `tests/test_scale_experiment.py::test_stage6_runs_two_nondegenerate_topologies_and_failure_scenarios` | `results/stage6/{star,ring}/lookups.csv`, `failures.json`, summary |
| E7: передача файла безопасными блоками через туннель | `file_transfer.py`, `file_transfer_experiment.py` | `tests/test_file_transfer.py`, `tests/test_file_transfer_experiment.py::test_file_transfer_experiment_completes_two_tunnel_profiles` | `results/stage7/comparison.json`, profile summaries и CSV |
| E8: повторяемые серии, метаданные и статистика | `stage8_experiment.py`, `analyze_stage8.py` | `tests/test_stage8_analysis.py`; полный стенд `stage8_experiment.py --repeats 5` | `results/stage8/manifest.json`, серии CSV/JSON, статистика, SVG и `results_interpretation.md` |
| E9: воспроизводимая установка, документы и CI | `README.md`, `USERGUIDE.md`, `docs/`, `.github/workflows/ci.yml` | Чистая установка; `ruff check`, `ruff format --check`, `pytest` | CI-лог GitHub Actions; итоговый ZIP и SHA-256 sidecar |

Тесты подтверждают поведение в описанных локальных сценариях. Они сами по себе не доказывают производительность в глобальном интернете, анонимность или стойкость к Eclipse/Sybil. См. ограничения в `THREAT_MODEL.md` и `COURSEWORK_REPORT.md`.

## Проверки отказов и расширений

| Пункты | Реализация | Проверка | Данные |
|---|---|---|---|
| E1-7, E1-8 | demo, extra_experiment | test_find_node_rpc, сравнение контактов | tests.xml, extra/serialization.csv |
| E2-4, E2-6, E2-9 | lookup, routing | test_recovery, test_iterative_lookup, scale_experiment | large/*/traces, routing-density.json |
| E3-2, E3-8, E4-8 | dht, extensions, ake | test_recovery | tests.xml |
| E4-3, E5-4 | secure_session, tunnel | test_secure_session, test_tunnel | evidence/E4-3.pcapng, E5-4.pcapng (ранняя версия) |
| E5-5, E5-6, E7-4 | tunnel_runtime, tunnel, file_transfer | test_recovery | tests.xml, stage7/*/transfers.csv |
| E6-1–8 | scale_experiment, config | test_scale_experiment, расширенный запуск | stage8/raw/run-01/scale, large/*/failures.json |
| E7-5, E7-6 | scripts/underlay.sh | linux-links | results/net-* после запуска на Linux |
| E7-7, E7-8 | extensions, extra_experiment | TLS-пробы и два пути | extra/profiles.csv, paths.json |
