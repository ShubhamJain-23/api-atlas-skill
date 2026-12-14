from django.urls import path, include
from rest_framework.routers import DefaultRouter

router = DefaultRouter()
router.register(r"accounts", AccountViewSet)
router.register(r"invoices", InvoiceViewSet)

urlpatterns = [
    path("reports/daily/", daily_report),
    path("reports/monthly/<int:month>/", monthly_report),
    path("audit/events/", audit_events),
    path("audit/events/<uuid:event_id>/", audit_event_detail),
]
