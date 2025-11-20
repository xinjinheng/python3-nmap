#  nmap3.py
#  
#  Copyright 2019 Wangolo Joel <wangolo@ldap.testlumiotic.com>
#  
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation; either version 2 of the License, or
#  (at your option) any later version.
#  
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#  
#  You should have received a copy of the GNU General Public License
#  along with this program; if not, write to the Free Software
#  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
#  MA 02110-1301, USA.
#  

__author__ = 'Wangolo Joel (inquiry@nmapper.com)'
__version__ = '1.9.3'
__last_modification__ = 'Jun/06/2025'

class NmapNotInstalledError(Exception):
    """Exception raised when nmap is not installed"""
    
    def __init__(self, path=""):
        self.message = f"Nmap is either not installed or we couldn't locate \
nmap path. Please ensure nmap is installed and provide right path string. \n\
Provided: {path if path else 'Not provided'}"
        super().__init__(self.message)
        
class NmapXMLParserError(Exception):
    """Exception raised when we can't parse the output"""
    
    def __init__(self, message="Unable to parse xml output"):
        self.message = message 
        super().__init__(message)

class NmapExecutionError(Exception):
    """Nmap execution failed"""
    def __init__(self, message, code=1, details=""):
        self.message = message
        self.code = code
        self.details = details
        super().__init__(message)

    def __str__(self):
        return f"{self.message}" + (f" (Code: {self.code})") if self.code else ""

class NmapNetworkTimeoutError(NmapExecutionError):
    """Network timeout occurred during nmap scan"""
    def __init__(self, timeout, message=None):
        self.timeout = timeout
        if message is None:
            message = f"Network timeout after {timeout} seconds"
        super().__init__(message, code=100, details=f"Timeout: {timeout} seconds")

class NmapTargetUnreachableError(NmapExecutionError):
    """Target is unreachable"""
    def __init__(self, target):
        self.target = target
        message = f"Target '{target}' is unreachable"
        super().__init__(message, code=200, details=f"Target: {target}")

class NmapPermissionError(NmapExecutionError):
    """Insufficient permissions to run nmap"""
    def __init__(self):
        super().__init__("Insufficient permissions to run nmap (try running as root)", code=300)

class NmapResourceError(NmapExecutionError):
    """Resource limitation error"""
    def __init__(self):
        super().__init__("Resource limitation encountered during scan", code=400)

class NmapXMLParserError(NmapExecutionError):
    """XML parsing error"""
    def __init__(self, message):
        super().__init__(f"XML parsing error: {message}", code=500)

class NmapDNSResolutionError(NmapExecutionError):
    """DNS resolution error"""
    def __init__(self, target):
        super().__init__(f"DNS resolution failed for target '{target}'", code=600, details=f"Target: {target}")

