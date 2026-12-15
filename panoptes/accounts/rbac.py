from functools import wraps

from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied

from panoptes.accounts.models import Role


def role_required(minimum: str):
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            if not request.user.has_role(minimum):
                raise PermissionDenied
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


class RoleRequiredMixin(LoginRequiredMixin):
    minimum_role = Role.ADMIN

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.has_role(self.minimum_role):
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)
