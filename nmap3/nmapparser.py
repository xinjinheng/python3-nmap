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
#  
import csv
import io
import os
import re
import shlex
import subprocess
import sys
import logging
from xml.etree import ElementTree as ET

class NmapCommandParser(object):
    """
    Object for parsing the xml results
    
    Each function below will correspond to the parse
    for each nmap command or option.
    """
    def __init__(self, xml_et):
        self.xml_et = xml_et
        self.xml_root = None
        self.logger = logging.getLogger(__name__)
        
    def filter_subdomains(self, xmlroot):
        """
        Given the xmlroot return all the subdomains from that tree
        """
        subdomains_list = []
        try:
            if xmlroot is not None:
                scanned_host = xmlroot.find("host")
                if scanned_host is None:
                    return subdomains_list
                
                hostscript = scanned_host.find("hostscript")
                if hostscript is None:
                    return subdomains_list
                
                script = hostscript.find("script")
                if script is None:
                    return subdomains_list
                
                first_table = script.find("table")
                if first_table is None:
                    return subdomains_list
                
                final_result_table = first_table.findall("table")
                if final_result_table is None:
                    return subdomains_list
                
                for table in final_result_table:
                    script_results = dict()
                    elem = table.findall("elem")
                    
                    for e in elem:
                        try:
                            key = e.attrib.get("key")
                            if key is not None:
                                script_results[key] = e.text
                        except AttributeError:
                            continue
                    
                    if script_results:
                        subdomains_list.append(script_results)
                      
        except Exception as e:
            self.logger.error(f"Error filtering subdomains: {e}")
        
        return subdomains_list
            
    def filter_top_ports(self, xmlroot):
        """
        Given the xmlroot return all the ports that are open from that tree
        """
        port_result_dict = {
            "runtime": self.parse_runtime(xmlroot),
            "stats": xmlroot.attrib.copy(),
            "task_results": self.parse_task_results(xmlroot),
            "hosts": {}
        }
        
        try:
            if xmlroot is not None:
                scanned_hosts = xmlroot.findall("host")
                
                for host in scanned_hosts:
                    address_elem = host.find("address")
                    if address_elem is None:
                        continue
                    
                    address = address_elem.get("addr", "")
                    if not address:
                        continue
                    
                    host_info = {
                        "osmatch": self.parse_os(host),
                        "ports": self.parse_ports(host),
                        "hostname": self.parse_hostnames(host),
                        "macaddress": self.parse_mac_address(host),
                        "state": self.get_hostname_state(host)
                    }
                    
                    port_result_dict["hosts"][address] = host_info
                      
        except Exception as e:
            self.logger.error(f"Error filtering top ports: {e}")
            raise NmapXMLParserError(f"Failed to parse top ports: {e}")
        
        return port_result_dict
   
    def os_identifier_parser(self, xmlroot):
        """
        Parser for identified OS
        """
        os_dict = {
            "runtime": self.parse_runtime(xmlroot),
            "stats": xmlroot.attrib.copy() if xmlroot is not None else {},
            "task_results": self.parse_task_results(xmlroot),
            "hosts": {}
        }
        
        try:
            if xmlroot is not None:
                hosts = xmlroot.findall("host")
                
                for host in hosts:
                    address_elem = host.find("address")
                    if address_elem is None:
                        continue
                        
                    address = address_elem.get("addr", "")
                    if not address:
                        continue
                        
                    host_info = {
                        "osmatch": self.parse_os(host),
                        "ports": self.parse_ports(host),
                        "hostname": self.parse_hostnames(host),
                        "macaddress": self.parse_mac_address(host)
                    }
                    
                    os_dict["hosts"][address] = host_info
                      
        except Exception as e:
            self.logger.error(f"Error parsing OS information: {e}")
        
        return os_dict
    
    def parse_os(self, host):
        """
        Parses OS results
        """
        os_list = []
        try:
            if host is not None:
                os = host.find("os")
                if os is None:
                    return os_list
                
                for match in os.findall("osmatch"):
                    match_info = match.attrib.copy()
                    
                    osclass_list = []
                    for osclass in match.findall("osclass"):
                        osclass_info = osclass.attrib.copy()
                        
                        cpe_list = []
                        for cpe in osclass.findall("cpe"):
                            cpe_text = cpe.text
                            if cpe_text is not None:
                                cpe_list.append(cpe_text)
                        
                        osclass_info["cpe"] = cpe_list
                        osclass_list.append(osclass_info)
                    
                    match_info["osclass"] = osclass_list
                    os_list.append(match_info)
                      
        except Exception as e:
            self.logger.error(f"Error parsing OS match: {e}")
        
        return os_list
            
    def parse_ports(self, xml_hosts):
        """
        Parse parts from xml
        """
        open_ports_list = []
        
        if xml_hosts is not None:
            ports_elem = xml_hosts.find("ports")
            if ports_elem is not None:
                for port in ports_elem.findall("port"):
                    open_ports = {}
                    try:
                        # 安全获取port属性
                        for key in port.attrib:
                            open_ports[key] = port.attrib.get(key)
                        
                        # 安全获取state
                        state = port.find('state')
                        if state is not None:
                            for key in state.attrib:
                                open_ports[key] = state.attrib.get(key)
                        
                        # 安全获取service
                        service = port.find('service')
                        if service is not None:
                            open_ports["service"] = service.attrib.copy()
                            cpe_list = []
                            for cp in service.findall("cpe"):
                                if cp.text is not None:
                                    cpe_list.append({"cpe": cp.text})
                            open_ports["cpe"] = cpe_list
                        
                        # Script
                        scripts = port.findall('script')
                        open_ports["scripts"] = self.parse_scripts(scripts) if scripts is not None else []
                        open_ports_list.append(open_ports)
                    except (AttributeError, KeyError):
                        continue  # 跳过有问题的端口条目
            
        return open_ports_list
                    
    def parse_runtime(self, xml):
        """
        Parse parts from xml
        """
        if xml is not None:
            runstats = xml.find("runstats")
            runtime = {}
            
            if runstats is not None:
                if runstats.find("finished") is not None:
                    return runstats.find("finished").attrib
        return {}

    def parse_task_results(self, xml):
        """
        Parse parts from xml
        """
        task_results_list = []

        if xml is not None:
            task_results = xml.findall('taskend')
            for task_result in task_results:
                task_results_list.append(task_result.attrib)
        return task_results_list
    
    def parse_mac_address(self, xml):
        """
        Parse parts from xml
        """
        if xml is not None:
            addresses = xml.findall("address")
            
            for addr in addresses:
                if(addr.attrib.get("addrtype") == "mac"):
                    return addr.attrib
        return None
    
    def parse_hostnames(self, host):
        """
        Parse parts from xml
        """
        hostnames_list = []
        
        if host is not None:
            hostnames = host.findall("hostnames/hostname")
            for host in hostnames:
                hostnames_list.append(host.attrib)
        return hostnames_list
    
    def get_hostname_state(self, xml):
        """
        Parse parts from xml
        """
        if xml is not None:
            state = xml.find("status")
            if(state is not None):
                return state.attrib
        return None
    
    def parse_scripts(self, scripts_xml):
        """
        Parses a list of script outputs
        """
        script_list = []
        
        if not scripts_xml:
            return script_list
            
        try:
            for script in scripts_xml:
                script_id = script.attrib.get('id')
                if script_id is None:
                    continue
                    
                script_output = script.attrib.get('output', '')
                script_data = self.convert_xml_elements(script)
                
                # 处理表格数据
                tables = script.findall('table')
                if tables:
                    table_data = self.convert_xml_tables(tables)
                    if table_data:
                        script_data['tables'] = table_data
                
                script_list.append({
                    'name': script_id,
                    'raw': script_output,
                    'data': script_data
                })
                     
        except Exception as e:
            self.logger.error(f"Error parsing scripts: {e}")
        
        return script_list

    def convert_xml_tables(self, xml_tables):
        """
        Helper function for converting XML table elements to table dict
        """
        table_dict = {}
        
        try:
            for table in xml_tables:
                table_key = table.attrib.get('key')
                if table_key is None:
                    table_key = 'unknown'
                    
                table_rows = []
                for t in table.findall("table"):
                    elem_list = t.findall("elem")
                    row = self.convert_xml_elements(elem_list)
                    if row:
                        table_rows.append(row)
                
                if table_rows:
                    table_dict[table_key] = table_rows
                      
        except Exception as e:
            self.logger.error(f"Error converting XML tables: {e}")
        
        return table_dict

    def convert_xml_elements(self, xml_obj):
        """
        Helper function for converting XML elements to dictionary
        """
        elem_dict = {}
        
        if not xml_obj:
            return elem_dict
            
        try:
            # 处理单个元素或元素列表
            elems = xml_obj.findall("elem") if hasattr(xml_obj, 'findall') else xml_obj
            
            for elem in elems:
                key = elem.attrib.get('key')
                if key is not None:
                    elem_dict[key] = elem.text
        except Exception as e:
            self.logger.error(f"Error converting XML elements: {e}")
        
        return elem_dict
