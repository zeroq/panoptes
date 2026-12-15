from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.views.generic import CreateView, ListView, UpdateView, View

from panoptes.accounts.audit import record_audit
from panoptes.accounts.forms import LoginForm, ProfileForm, UserCreateForm, UserUpdateForm
from panoptes.accounts.models import AuditLog, Role, User
from panoptes.accounts.rbac import RoleRequiredMixin


@login_required
def dashboard(request):
    is_admin = request.user.has_role(Role.ADMIN)
    context = {
        "is_admin": is_admin,
        "user_count": User.objects.count() if is_admin else None,
        "audit_count": AuditLog.objects.count() if is_admin else None,
        "recent_audit": (
            AuditLog.objects.select_related("actor")[:8] if is_admin else AuditLog.objects.none()
        ),
    }
    return render(request, "dashboard.html", context)


class LoginView(auth_views.LoginView):
    template_name = "accounts/login.html"
    authentication_form = LoginForm
    redirect_authenticated_user = True

    def form_valid(self, form):
        response = super().form_valid(form)
        record_audit(self.request.user, "auth.login", target=self.request.user)
        return response


class LogoutView(auth_views.LogoutView):
    next_page = reverse_lazy("accounts:login")

    def post(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            record_audit(request.user, "auth.logout", target=request.user)
        return super().post(request, *args, **kwargs)


@login_required
def profile(request):
    if request.method == "POST":
        form = ProfileForm(request.POST, instance=request.user)
        if form.is_valid():
            form.save()
            record_audit(
                request.user,
                "user.profile_update",
                target=request.user,
                metadata={"fields": form.changed_data},
            )
            messages.success(request, "Profile updated.")
            return redirect("accounts:profile")
    else:
        form = ProfileForm(instance=request.user)
    return render(request, "accounts/profile.html", {"form": form})


class UserListView(RoleRequiredMixin, ListView):
    model = User
    template_name = "accounts/user_list.html"
    context_object_name = "users"
    minimum_role = Role.ADMIN

    def get_queryset(self):
        return User.objects.order_by("username")


class UserCreateView(RoleRequiredMixin, CreateView):
    model = User
    form_class = UserCreateForm
    template_name = "accounts/user_form.html"
    success_url = reverse_lazy("accounts:user_list")
    minimum_role = Role.ADMIN
    extra_context = {"title": "New user", "submit_label": "Create user"}

    def form_valid(self, form):
        response = super().form_valid(form)
        record_audit(self.request.user, "user.create", target=self.object)
        messages.success(self.request, f"Created user {self.object.username}.")
        return response


class UserUpdateView(RoleRequiredMixin, UpdateView):
    model = User
    form_class = UserUpdateForm
    template_name = "accounts/user_form.html"
    success_url = reverse_lazy("accounts:user_list")
    minimum_role = Role.ADMIN
    extra_context = {"title": "Edit user", "submit_label": "Save changes"}

    def form_valid(self, form):
        response = super().form_valid(form)
        record_audit(
            self.request.user,
            "user.update",
            target=self.object,
            metadata={"fields": form.changed_data},
        )
        messages.success(self.request, f"Updated user {self.object.username}.")
        return response


class UserToggleActiveView(RoleRequiredMixin, View):
    minimum_role = Role.ADMIN

    def post(self, request, pk):
        user = get_object_or_404(User, pk=pk)
        if user == request.user:
            messages.error(request, "You cannot deactivate your own account.")
            return redirect("accounts:user_list")
        user.is_active = not user.is_active
        user.save(update_fields=["is_active"])
        record_audit(
            request.user,
            "user.activate" if user.is_active else "user.deactivate",
            target=user,
        )
        state = "activated" if user.is_active else "deactivated"
        messages.success(request, f"User {user.username} {state}.")
        return redirect("accounts:user_list")


class AuditLogListView(RoleRequiredMixin, ListView):
    model = AuditLog
    template_name = "accounts/audit_list.html"
    context_object_name = "entries"
    paginate_by = 50
    minimum_role = Role.ADMIN

    def get_queryset(self):
        return AuditLog.objects.select_related("actor")
