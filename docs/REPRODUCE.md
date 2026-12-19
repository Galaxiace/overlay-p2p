# Воспроизведение

Windows 11, Python 3.13 x64. Все команды выполняются по очереди из корня чистой копии в одном PowerShell. При ошибке остановитесь. Стенд сам запускает узлы. Порты 9700–9712 должны быть свободны.

```powershell
py -3.13 -m venv .venv
.\run.bat -m pip install -r requirements-lock.txt
.\run.bat -m ruff check .
.\run.bat -m ruff format --check .
.\run.bat scripts\check_docs.py
.\run.bat -m pytest -q --junitxml=results\tests.xml
.\run.bat extra_experiment.py
.\run.bat file_transfer_experiment.py --config config/file-transfer-4k.json --compare-config config/file-transfer-16k.json --state-dir .state\stage7 --output-dir results\stage7 --seed 7012026
$env:OVERLAY_N='21'
try { .\run.bat scale_experiment.py --state-dir .state\large --output-dir results\large --seed 6012026 } finally { Remove-Item Env:OVERLAY_N }
.\run.bat stage8_experiment.py --output-dir results\stage8 --state-dir .state\stage8 --seed 8012026 --repeats 5
if ($LASTEXITCODE -eq 0) { .\run.bat analyze_stage8.py --input-dir results\stage8\raw --output-dir results\stage8\analysis }
Get-Content -Encoding UTF8 results\stage8\analysis\analysis_summary.json
```

Каталог отдельного базового запуска: results/stage8/raw/run-01/scale. Повторы 02–05 аналогичны. Сверяйте идентификаторы в traces, а не только итоговые флаги. Manifest находится в results/stage8. Для повторения создайте новые каталоги состояния и результатов.

## Дополнительные опыты

extra_experiment.py сохраняет в results/extra три файла. В serialization.csv измеряются тела сообщений с IPv4 без заголовка кадра.

| Формат | 1 контакт | 3 | 4 | 16 | Валидация и расширение |
|---|---:|---:|---:|---:|---|
| JSON |111|331|441|1761|Проверка имён и типов полей. Новые необязательные поля совместимы со старым чтением.|
| Двоичный !32s4sH |38|114|152|608|Контроль кратности длины и диапазонов. Изменение структуры требует версионирования.|

В RPC оставлен JSON: при лимите 65536 байт даже 16 контактов занимают менее 3% кадра, а имена полей упрощают диагностику.

В profiles.csv сравниваются random и ema: одинаковые шесть узлов, 15 раундов по три различных контакта, остановки перед раундами 3 и 8 с нуля. Стоимость = EMA времени в мс + 100 × (1 − EMA успеха) + 25 × серия отказов + 10 за повтор подсети. Вес нового наблюдения 0,25. Цель — больше успешных TLS-проб из 45. Loopback не проверяет разнообразие подсетей. Это отдельный опыт выбора, а не измерение доставки.

paths.json проверяет две независимые точки входа с общей целью. При недоступности первой сравниваются отдельные ответы и итерации: ожидается 2/2, затем 1/2. Это модель потери одного пути, не полная защита от Sybil.

## Реальные ограничения IP и netem

В отдельной Linux VM с iproute2, ping, Python 3.13 и правами создания сетевых пространств имён: установите зависимости в .venv, затем выполните из корня `sudo bash scripts/underlay.sh "$PWD/.venv/bin/python"`. В CI это задание linux-links. Узлы A и B связаны сетью 10.81.0.0/30, B и C сетью 10.81.0.4/30. Маршрута A–C нет, пересылка на B отключена. В results/net-* должны быть таблицы маршрутов, две успешные проверки соседей и недоступность C из A. Из A в B выполняется по 30 TLS FIND_NODE: без воздействия, с 20 мс на выходе A, затем с теми же 20 мс и потерями 1%. Сравнивайте медианы времени успешных RPC и долю ошибок. Это измерение одного RPC, без утверждений о полной сети.
