# 全ての extension をロードして、レジストリに登録する

import importlib
import pkgutil


def _import_all_submodules():
    package_name = __name__
    for _, module_name, is_pkg in pkgutil.walk_packages(__path__, prefix=f"{package_name}."):
        if not is_pkg:
            importlib.import_module(module_name)


_import_all_submodules()
