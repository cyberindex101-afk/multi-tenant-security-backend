import hashlib

from django.db import migrations, models


def hash_existing_keys(apps, schema_editor):
    Tenant = apps.get_model("tenants", "Tenant")
    for tenant in Tenant.objects.all():
        raw = str(tenant.api_key)
        tenant.api_key_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        tenant.api_key_hint = raw[:10]
        tenant.save(update_fields=["api_key_hash", "api_key_hint"])


class Migration(migrations.Migration):
    dependencies = [
        ("tenants", "0002_tenant_api_key_alter_tenant_id_alter_tenant_name"),
    ]

    operations = [
        migrations.AddField(
            model_name="tenant",
            name="api_key_hash",
            field=models.CharField(editable=False, max_length=64, null=True),
        ),
        migrations.AddField(
            model_name="tenant",
            name="api_key_hint",
            field=models.CharField(blank=True, editable=False, max_length=16, default=""),
            preserve_default=False,
        ),
        migrations.RunPython(hash_existing_keys, migrations.RunPython.noop),
        migrations.RemoveField(model_name="tenant", name="api_key"),
        migrations.AlterField(
            model_name="tenant",
            name="api_key_hash",
            field=models.CharField(editable=False, max_length=64, unique=True),
        ),
    ]
