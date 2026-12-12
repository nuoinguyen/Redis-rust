"""Run the built container, verify RESP2, memory configuration and restart.
Requires local Docker; uses a disposable container and anonymous volume.
"""
import runpy
if __name__=='__main__':runpy.run_module('integration.container_runtime',run_name='__main__')
