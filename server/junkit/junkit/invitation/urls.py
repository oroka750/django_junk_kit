from django.urls import path

from . import views

urlpatterns = [
    path("invitations/accept/", views.accept_invitation, name="accept_invitation"),
]