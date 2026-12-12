# Private Exit

Private Exit настраивает двухэтапный выход в интернет с Mac через Happ. Happ подключается к узлу из вашей подписки, затем к вашему VPS. Для трафика выбранного профиля сайты видят публичный IP VPS. В исходной конфигурации сервер находится в Германии, поэтому парные профили имеют суффикс `→ DE`.

```text
Mac с Happ → узел поставщика подписки → ваш VPS → сайт
```

Ansible настраивает VPS с 3x-ui и Caddy, выпускающим сертификат для HTTPS-входа. На Mac скрипт собирает парные профили из подписок поставщиков, а локальная служба выдаёт их Happ как отдельную подписку. Исходные профили и глобальные исключения приложений в Happ сохраняются. Чтобы вернуться к одноэтапному маршруту, выберите исходный профиль.

## Что понадобится

- **Mac и Terminal.** Нужны права администратора, Homebrew и Python 3.12 или новее для Ansible. Агенты запускаются через системный `/usr/bin/python3`. Проверьте его отдельно. Если macOS предлагает установить Command Line Tools, выполните `xcode-select --install` и дождитесь завершения.
- **Happ и подписка.** Установите Happ в `/Applications/Happ.app`. Подключите рабочий исходный профиль и включите локальные SOCKS- и HTTP-прокси. Репозиторий использует ядро из приложения и HTTPS-ссылку на подписку вашего поставщика. Саму подписку предоставляет поставщик.
- **VPS и DNS.** Для первого развёртывания нужен выделенный сервер Debian 13 с публичным IPv4, доступом root через консоль провайдера и возможностью менять DNS домена или поддомена. Ansible установит и настроит службы, включит UFW и отключит парольный и root-вход по SSH после создания администратора. Держите консоль провайдера доступной.

Если HTTPS-вход уже настроен и у вас есть выданный для него `https-client.json`, выполните шаг 1, укажите в настройках адрес VPS, HTTPS-имя и локальные порты Happ, затем переходите к шагу 4.

## 1. Подготовьте Mac и настройки

Клонируйте репозиторий, откройте его каталог в Terminal и выполняйте команды из его корня. Проверьте зависимости и установите Ansible в виртуальное окружение:

```sh
brew --version
python3 --version
/usr/bin/python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
ansible-galaxy collection install -r requirements.yml
ansible-playbook --version
```

Если `python3` показывает версию ниже 3.12, установите подходящую версию и используйте её для создания окружения. В новом окне Terminal повторяйте `source .venv/bin/activate` перед командами Ansible.

Скопируйте [пример настроек](inventory/group_vars/all/private_exit.json.example). Команда сохраняет существующий локальный файл, если он уже есть.

```sh
(umask 077; cp -n inventory/group_vars/all/private_exit.json.example inventory/group_vars/all/private_exit.json)
```

Откройте `inventory/group_vars/all/private_exit.json` и заполните поля вложенного объекта `private_exit`. Git игнорирует этот файл.

| Поле | Что указать |
|---|---|
| `ipv4`, `https_name` | Публичный IPv4 вашего VPS и полное доменное имя для HTTPS-входа |
| `admin` | Пользователь VPS, которого создаст Ansible для администрирования |
| `https_enabled` | `true` для актуального маршрута |
| `happ_socks_port`, `happ_http_port` | Порты локальных прокси в Happ. Исходные значения — `10808` и `10809` |
| `feed_port` | Свободный локальный порт подписки. Исходное значение — `18081` |

Если будете устанавливать PF, также укажите IPv6 своего VPS. `xui_version` и `xui_update_sha256` образуют пару. Порядок их изменения описан в [руководстве по сопровождению](docs/operations.md#обновление-установки).

## 2. Подготовьте VPS

Откройте TCP 22 во входящих правилах провайдера. С включённым исходным профилем Happ проверьте доступность порта через локальный SOCKS-прокси:

```sh
vps_ip=$(python3 scripts/private_exit_config.py ipv4)
socks_port=$(python3 scripts/private_exit_config.py happ_socks_port)
ssh_proxy="ProxyCommand=nc -X 5 -x 127.0.0.1:$socks_port %h %p"
nc -G 5 -X 5 -x "127.0.0.1:$socks_port" -vz "$vps_ip" 22
```

Если проверка не проходит, проверьте состояние исходного профиля, SOCKS-порт и доступность TCP 22 со стороны первого узла. Затем создайте на Mac ключ SSH и ключ для зашифрованных резервных копий:

```sh
ANSIBLE_LOCAL_TEMP=/private/tmp ansible-playbook -i localhost, -c local playbooks/private-exit.yml
```

С этим инвентарём Ansible выполняет только локальную часть. Предупреждение о том, что группа `private_exit` не найдена, ожидаемо. Проверьте наличие `secrets/private-exit/id_ed25519.pub` и `secrets/private-exit/age-identity.txt`.

В консоли VPS выполните `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. При первом SSH-подключении сравните отпечаток ключа с выводом консоли. Добавьте публичный ключ root и проверьте, что вход по ключу выводит `0`:

```sh
ssh-copy-id -i secrets/private-exit/id_ed25519.pub -o "$ssh_proxy" "root@$vps_ip"
ssh -o BatchMode=yes -i secrets/private-exit/id_ed25519 -o "$ssh_proxy" "root@$vps_ip" 'id -u'
```

Если `ssh-copy-id` недоступен или парольный вход выключен, добавьте содержимое **публичного** файла `id_ed25519.pub` в `/root/.ssh/authorized_keys` через консоль провайдера и повторите проверку. На минимальном образе проверьте в консоли наличие `sudo`. Если пакета нет, установите его командой `apt-get update && apt-get install -y sudo` от root.

Создайте администратора, затем проверьте его SSH-ключ и sudo. Команда `ssh` должна вывести `0`:

```sh
ANSIBLE_LOCAL_TEMP=/private/tmp ansible-playbook playbooks/private-exit-bootstrap.yml
vps_admin=$(python3 scripts/private_exit_config.py admin)
ssh -o BatchMode=yes -i secrets/private-exit/id_ed25519 -o "$ssh_proxy" "$vps_admin@$vps_ip" 'sudo -n id -u'
```

После успешной проверки примените базовую настройку:

```sh
ANSIBLE_LOCAL_TEMP=/private/tmp ansible-playbook playbooks/private-exit.yml
```

Плейбук установит 3x-ui, настроит базовые службы и таймеры резервного копирования и обновления. Он сохранит данные панели в `secrets/private-exit/panel.env`. Для следующих запусков используется уже созданный администратор. При ошибке SSH проверьте настройки через консоль провайдера.

## 3. Включите HTTPS-вход на VPS

Создайте запись DNS типа A для `private_exit.https_name`, направленную на `private_exit.ipv4`. Используйте режим **DNS only**, если ваш DNS-провайдер предлагает проксирование. Для этой установки оставьте имя без записи AAAA. Разрешите входящие TCP 80 и 443 в firewall провайдера. Они нужны для HTTPS и получения сертификата. Правила UFW на сервере применяет плейбук.

```sh
dig +short A "$(python3 scripts/private_exit_config.py https_name)"
```

Когда DNS возвращает только IPv4 вашего VPS, запустите:

```sh
ANSIBLE_LOCAL_TEMP=/private/tmp ansible-playbook playbooks/private-exit-https.yml
test -s secrets/private-exit/https-client.json
```

При успехе файл `https-client.json` содержит данные для подключения к HTTPS-входу. Если плейбук остановился на проверке DNS, дождитесь обновления записи и повторите запуск. Если подключение через пару позже не пройдёт, [диагностика](docs/operations.md#диагностика-парных-профилей) поможет проверить каждый участок отдельно.

## 4. Добавьте парную подписку в Happ

Создайте защищённый каталог, если его ещё нет:

```sh
mkdir -p -m 700 secrets/private-exit
chmod 700 secrets/private-exit
```

Для готового VPS положите выданный вам `https-client.json` в этот каталог. Если вы выполнили шаг 3, файл уже там. Ограничьте доступ к файлам и откройте список исходных подписок в редакторе:

```sh
chmod 600 secrets/private-exit/https-client.json
(umask 077; touch secrets/private-exit/subscriptions.txt)
chmod 600 secrets/private-exit/subscriptions.txt
nano secrets/private-exit/subscriptions.txt
```

Вставьте по одной исходной HTTPS-ссылке поставщика на строку. В `nano` сохраните файл через Ctrl+O и Enter, затем выйдите через Ctrl+X. При запущенном Happ примените клиентский плейбук:

```sh
ANSIBLE_LOCAL_TEMP=/private/tmp ansible-playbook playbooks/private-exit-pairs-client.yml
test -s secrets/private-exit/paired-subscription.json
```

Плейбук создаёт первый снимок и запускает два фоновых агента. Один обновляет подборку раз в 15 минут, второй выдаёт её по локальному URL. Если снимок не появился, сначала проверьте наличие входных файлов, доступность подписки в текущей сети и [диагностику обновления](docs/operations.md#диагностика-парных-профилей).

Скопируйте локальный URL в буфер обмена:

```sh
printf 'http://127.0.0.1:%s/%s' "$(python3 scripts/private_exit_config.py feed_port)" \
  "$(cat secrets/private-exit/feed-token)" | pbcopy
```

В Happ добавьте подписку по URL, вставьте адрес из буфера обмена, назовите подписку `Local` и включите автообновление раз в час. Обновите её вручную для первой загрузки и подключите один из профилей с суффиксом `→ DE`. Локальный URL содержит секретный токен. Храните его вместе с остальными данными из `secrets/private-exit/`.

## 5. Проверьте маршрут и пользуйтесь им

С подключённым профилем `→ DE` выполните запрос через HTTP-прокси Happ и выведите ожидаемый адрес из настроек:

```sh
http_port=$(python3 scripts/private_exit_config.py happ_http_port)
/usr/bin/curl -q --noproxy '' --fail --silent --show-error --max-time 15 \
  --proxy "http://127.0.0.1:$http_port" https://api.ipify.org
printf '\nОжидаемый адрес VPS: %s\n' "$(python3 scripts/private_exit_config.py ipv4)"
```

Первый адрес должен совпасть с адресом VPS. Если провалился запрос, проверьте активный профиль и HTTP-порт. Если `Local` не показывает актуальные профили, запустите `scripts/private-exit-pair-diag.py delivery`. Команда проверяет, забрал ли Happ текущую подборку. Если пара подключилась, но адрес отличается, начните с `scripts/private-exit-pair-diag.py probe` и [таблицы результатов](docs/operations.md#диагностика-парных-профилей).

В повседневной работе выбирайте `→ DE`, когда нужен выход через VPS, и исходный профиль, когда нужен маршрут только через поставщика. Положительный результат `curl` подтверждает маршрут через явно указанный прокси. Для проверки конкретного приложения проверьте внешний адрес в самом приложении с учётом его настроек и исключений Happ.

Каталог `secrets/private-exit/` исключён из Git. В нём лежат ключи, данные панели, ссылки поставщиков, токен, снимки подписки и журналы. Храните ключ SSH `id_ed25519`, ключ расшифровки `age-identity.txt` и клиентские данные в защищённой резервной копии вне Mac.

## Дополнительная защита и сопровождение

После проверки маршрута можно установить [системный kill-switch PF](docs/operations.md#kill-switch-для-парных-профилей) или [правила LuLu для Chrome и Claude Code](docs/operations.md#lulu-для-claude-и-chrome). PF меняет сетевой доступ всего Mac, LuLu применяет правила к указанным приложениям. В руководстве описаны порядок включения, проверка поведения при отключённом Happ и восстановление доступа.

- [Обновления, диагностика, панель и резервные копии](docs/operations.md)
- [Устаревший маршрут через SSH и локальный Xray](docs/legacy.md)
