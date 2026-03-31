from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name='ScanHistory',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('url', models.URLField(max_length=2048, verbose_name='URL')),
                ('risk_score', models.IntegerField(verbose_name='Уровень риска (%)')),
                ('status', models.CharField(max_length=20, verbose_name='Статус')),
                ('reasons', models.JSONField(default=list, verbose_name='Причины')),
                ('created_at', models.DateTimeField(auto_now_add=True, verbose_name='Дата проверки')),
            ],
            options={
                'verbose_name': 'История проверок',
                'verbose_name_plural': 'История проверок',
                'ordering': ['-created_at'],
            },
        ),
    ]
