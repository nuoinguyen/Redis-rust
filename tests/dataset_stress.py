"""Entry point for isolated dataset/cgroup test."""
import runpy
if __name__=='__main__':runpy.run_module('performance.dataset_stress',run_name='__main__')
