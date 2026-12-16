class DeploymentError(Exception):
    pass


class DeploymentConfigurationError(DeploymentError):
    pass


class DeploymentConflict(DeploymentError):
    pass
