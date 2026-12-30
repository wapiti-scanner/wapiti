# How many parameters sharing the same name are attacked in a request (--max-same-name, 0 for no limit).
# They are usually handled by the same code: attacking the 100 checkboxes of a list multiplies the requests by 100.
# The command line needs it too: it is not in attack.py so that wapiti-getcookie doesn't load the attack code.
DEFAULT_MAX_SAME_NAME = 2
