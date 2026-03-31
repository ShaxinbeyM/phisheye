from django.contrib import admin
from .models import ScanHistory


@admin.register(ScanHistory)
class ScanHistoryAdmin(admin.ModelAdmin):
    list_display = ['url', 'risk_score', 'status', 'created_at']
    list_filter = ['status']
    search_fields = ['url']
    readonly_fields = ['created_at']
    ordering = ['-created_at']
