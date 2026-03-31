from django.db import models


class ScanHistory(models.Model):
    """Модель для хранения истории проверок URL"""
    url = models.URLField(max_length=2048, verbose_name="URL")
    risk_score = models.IntegerField(verbose_name="Уровень риска (%)")
    status = models.CharField(max_length=20, verbose_name="Статус")
    reasons = models.JSONField(default=list, verbose_name="Причины")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Дата проверки")

    class Meta:
        ordering = ['-created_at']
        verbose_name = "История проверок"
        verbose_name_plural = "История проверок"

    def __str__(self):
        return f"{self.url} → {self.risk_score}% ({self.status})"

    def get_status_color(self):
        if self.risk_score <= 30:
            return 'safe'
        elif self.risk_score <= 70:
            return 'suspicious'
        else:
            return 'danger'
