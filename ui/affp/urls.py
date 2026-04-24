"""
URL configuration for affp project.
"""

from affp.views import health
from django.urls import path

urlpatterns = [
    path("health/", health),
]
