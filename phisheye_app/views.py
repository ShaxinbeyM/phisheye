"""
PhishEye — Views
"""

from django.shortcuts import render, redirect
from django.views.decorators.http import require_http_methods
from django.contrib import messages

from .analyzer import analyze_url_full
from .models import ScanHistory


def index(request):
    """Главная страница с формой ввода URL"""
    history = ScanHistory.objects.all()[:10]
    examples = [
        'google.com',
        'paypal-secure-login.xyz',
        'http://192.168.1.1/login',
        'amazon-account-verify.tk',
    ]
    return render(request, 'phisheye_app/index.html', {'history': history, 'examples': examples})


@require_http_methods(["POST"])
def scan(request):
    """Принимает URL, запускает анализ, сохраняет результат"""
    url = request.POST.get('url', '').strip()

    # Валидация: пустой ввод
    if not url:
        messages.error(request, 'Пожалуйста, введите URL для проверки.')
        return redirect('index')

    # Базовая валидация формата
    if len(url) > 2048:
        messages.error(request, 'URL слишком длинный.')
        return redirect('index')

    # Запускаем анализ
    try:
        result = analyze_url_full(url)
    except Exception as e:
        messages.error(request, f'Ошибка при анализе: {str(e)}')
        return redirect('index')

    # Сохраняем в историю
    try:
        scan_obj = ScanHistory.objects.create(
            url=url,
            risk_score=result['risk_score'],
            status=result['status'],
            reasons=result['reasons'],
        )
    except Exception:
        scan_obj = None

    context = {
        'url': url,
        'result': result,
        'scan_id': scan_obj.id if scan_obj else None,
    }
    return render(request, 'phisheye_app/result.html', context)


def history_view(request):
    """Страница истории всех проверок"""
    scans = ScanHistory.objects.all()
    return render(request, 'phisheye_app/history.html', {'scans': scans})


def clear_history(request):
    """Очистить историю проверок"""
    if request.method == 'POST':
        ScanHistory.objects.all().delete()
        messages.success(request, 'История проверок очищена.')
    return redirect('history')
