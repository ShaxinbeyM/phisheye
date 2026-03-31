"""
PhishEye — Основная логика анализа фишинговых сайтов
"""

import re
import socket
import requests
from urllib.parse import urlparse
from bs4 import BeautifulSoup


# ─────────────────────────────────────────────
# Константы
# ─────────────────────────────────────────────

SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.zip']
TRUSTED_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'wikipedia.org',
    'twitter.com', 'instagram.com', 'linkedin.com', 'github.com', 'microsoft.com',
    'apple.com', 'netflix.com', 'reddit.com', 'yandex.ru', 'vk.com',
]

REQUEST_TIMEOUT = 8  # секунд


# ─────────────────────────────────────────────
# Вспомогательные функции
# ─────────────────────────────────────────────

def is_ip_address(hostname: str) -> bool:
    """Проверяет, является ли хост IP-адресом, а не доменным именем"""
    try:
        socket.inet_aton(hostname)
        return True
    except socket.error:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, hostname)
        return True
    except socket.error:
        return False


def is_trusted_domain(hostname: str) -> bool:
    """Проверяет, входит ли домен в список доверенных"""
    hostname = hostname.lower().lstrip('www.')
    return any(hostname == td or hostname.endswith('.' + td) for td in TRUSTED_DOMAINS)


# ─────────────────────────────────────────────
# Анализаторы
# ─────────────────────────────────────────────

def analyze_url(url: str) -> list[dict]:
    """
    Анализирует структуру URL и возвращает список найденных рисков.
    Каждый риск — dict с ключами: weight (int), message (str)
    """
    risks = []
    parsed = urlparse(url)
    hostname = parsed.hostname or ''

    # 1. Длина URL
    if len(url) > 100:
        risks.append({'weight': 20, 'message': f'Очень длинный URL ({len(url)} символов) — классический признак фишинга'})
    elif len(url) > 75:
        risks.append({'weight': 10, 'message': f'Подозрительно длинный URL ({len(url)} символов)'})

    # 2. Символ @ в URL (скрывает реальный хост)
    if '@' in url:
        risks.append({'weight': 30, 'message': 'Символ "@" в URL — браузер игнорирует всё до него, скрывая реальный адрес'})

    # 3. Множество точек в домене
    dot_count = hostname.count('.')
    if dot_count >= 4:
        risks.append({'weight': 20, 'message': f'Слишком много субдоменов ({dot_count} точки) — попытка имитации легитимного домена'})
    elif dot_count == 3:
        risks.append({'weight': 10, 'message': 'Несколько уровней субдоменов — возможная маскировка'})

    # 4. IP-адрес вместо домена
    if is_ip_address(hostname):
        risks.append({'weight': 30, 'message': 'Используется IP-адрес вместо доменного имени — сайты с добросовестными намерениями так не делают'})

    # 5. Подозрительный TLD
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            risks.append({'weight': 20, 'message': f'Подозрительное доменное расширение «{tld}» — часто используется мошенниками из-за низкой стоимости'})
            break

    # 6. Дефисы в домене (имитация бренда: pay-pal.com)
    domain_parts = hostname.split('.')
    main_domain = domain_parts[-2] if len(domain_parts) >= 2 else hostname
    if '-' in main_domain:
        risks.append({'weight': 15, 'message': f'Дефис в имени домена «{main_domain}» — частый приём для имитации известных брендов'})

    # 7. Цифры в домене
    if re.search(r'\d', main_domain):
        risks.append({'weight': 10, 'message': f'Цифры в имени домена «{main_domain}» — нетипично для легитимных сервисов'})

    # 8. Ключевые фишинговые слова в URL
    phishing_keywords = ['secure', 'account', 'update', 'login', 'verify', 'bank',
                         'paypal', 'password', 'confirm', 'signin', 'wallet', 'support']
    found_keywords = [kw for kw in phishing_keywords if kw in url.lower()]
    if len(found_keywords) >= 2:
        risks.append({'weight': 20, 'message': f'Несколько фишинговых ключевых слов в URL: {", ".join(found_keywords)}'})
    elif found_keywords:
        risks.append({'weight': 10, 'message': f'Фишинговое ключевое слово в URL: «{found_keywords[0]}»'})

    return risks


def analyze_https(url: str) -> list[dict]:
    """Проверяет использование HTTPS"""
    risks = []
    if not url.lower().startswith('https://'):
        risks.append({'weight': 30, 'message': 'Сайт не использует HTTPS — данные передаются в открытом виде, возможен перехват'})
    return risks


def analyze_html(url: str) -> tuple[list[dict], str | None]:
    """
    Загружает страницу и анализирует её HTML.
    Возвращает (список рисков, итоговый URL после редиректов или None при ошибке)
    """
    risks = []
    final_url = None

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                      '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
    }

    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT, headers=headers,
                                allow_redirects=True, verify=False)
        final_url = response.url

        # Проверка редиректов
        if response.history:
            original_host = urlparse(url).hostname or ''
            final_host = urlparse(final_url).hostname or ''
            if original_host != final_host:
                risks.append({'weight': 20, 'message': f'Подозрительный редирект: {original_host} → {final_host}'})

        soup = BeautifulSoup(response.text, 'html.parser')

        # Форма с паролем
        password_inputs = soup.find_all('input', {'type': 'password'})
        if password_inputs:
            risks.append({'weight': 30, 'message': f'Обнаружена форма ввода пароля ({len(password_inputs)} поле) — возможная кража учётных данных'})

        # Скрытые iframe
        iframes = soup.find_all('iframe')
        hidden_iframes = [f for f in iframes if
                          f.get('style', '').find('display:none') != -1 or
                          f.get('style', '').find('display: none') != -1 or
                          f.get('width') == '0' or f.get('height') == '0']
        if hidden_iframes:
            risks.append({'weight': 30, 'message': f'Обнаружены скрытые iframe ({len(hidden_iframes)} шт.) — используются для кражи данных или клик-джекинга'})
        elif iframes:
            risks.append({'weight': 10, 'message': f'Обнаружены iframe ({len(iframes)} шт.) — могут загружать вредоносный контент'})

        # Внешние JS-скрипты с подозрительных доменов
        scripts = soup.find_all('script', src=True)
        ext_scripts = [s['src'] for s in scripts if s['src'].startswith('http') and
                       urlparse(s['src']).hostname != urlparse(url).hostname]
        if len(ext_scripts) > 5:
            risks.append({'weight': 10, 'message': f'Много внешних JavaScript скриптов ({len(ext_scripts)}) — возможна загрузка вредоносного кода'})

        # Отсутствие favicon (небрежно сделанный фишинговый сайт)
        favicon = soup.find('link', rel=lambda r: r and 'icon' in r)
        if not favicon:
            risks.append({'weight': 5, 'message': 'Отсутствует favicon — признак небрежно скопированного сайта'})

        # Низкое количество текста (пустые страницы-ловушки)
        text_length = len(soup.get_text(strip=True))
        if text_length < 200:
            risks.append({'weight': 10, 'message': 'Очень мало текстового контента — возможно пустой шаблон для сбора данных'})

    except requests.exceptions.SSLError:
        risks.append({'weight': 20, 'message': 'Ошибка SSL-сертификата — сертификат недействителен или самоподписан'})
    except requests.exceptions.ConnectionError:
        risks.append({'weight': 10, 'message': 'Не удалось подключиться к сайту — возможно, сайт уже заблокирован'})
    except requests.exceptions.Timeout:
        risks.append({'weight': 10, 'message': 'Превышено время ожидания ответа от сервера'})
    except Exception:
        pass  # Другие ошибки — не добавляем риск

    return risks, final_url


# ─────────────────────────────────────────────
# Главная функция
# ─────────────────────────────────────────────

def analyze_url_full(url: str) -> dict:
    """
    Полный анализ URL. Возвращает словарь:
    {
        risk_score: int,
        status: str,
        status_class: str,
        reasons: list[str],
        final_url: str | None,
        trusted: bool,
    }
    """
    # Нормализация URL
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or '').lstrip('www.')

    # Проверка доверенного домена — пропускаем глубокий анализ
    if is_trusted_domain(hostname):
        return {
            'risk_score': 0,
            'status': 'Безопасно',
            'status_class': 'safe',
            'reasons': [f'«{hostname}» входит в список проверенных и надёжных доменов'],
            'final_url': url,
            'trusted': True,
        }

    all_risks = []

    # Запускаем все анализаторы
    all_risks += analyze_https(url)
    all_risks += analyze_url(url)
    html_risks, final_url = analyze_html(url)
    all_risks += html_risks

    # Вычисляем итоговый score
    total_score = sum(r['weight'] for r in all_risks)
    risk_score = min(total_score, 100)

    # Определяем статус
    if risk_score <= 30:
        status = 'Безопасно'
        status_class = 'safe'
    elif risk_score <= 70:
        status = 'Подозрительно'
        status_class = 'suspicious'
    else:
        status = 'Опасно'
        status_class = 'danger'

    reasons = [r['message'] for r in all_risks]

    return {
        'risk_score': risk_score,
        'status': status,
        'status_class': status_class,
        'reasons': reasons,
        'final_url': final_url or url,
        'trusted': False,
    }
