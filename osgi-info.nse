local bin = require "bin"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local strbuf = require "strbuf"
local table = require "table"

description = [[
Gathers information (a list of server properties) from an Eclipse Equinoxe OSGi (Open Service Gateway initiative) console.

References:
	* https://www.eclipse.org/equinox/documents/quickstart-framework.php
]]

author = "Quentin Kaiser"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"default","discovery","safe","version"}

portrule = shortport.service('telnet')

action = function(host,port)
	local telnet_eol = "\r\n"
	local result = stdnse.output_table()
	
	local prompt_regexp = "(osgi>)"
	local props_regexp = "([^=]+)=([^\r|^\n]*)"

	local props_cmd = "getprop"
	local disconnect_cmd = "disconnect"
	local confirm_cmd = "y"

	local socket = nmap.new_socket()
	local catch = function() socket:close() end
	local try = nmap.new_try(catch)

	try(socket:connect(host,port))
	socket:set_timeout(7500)
	data = try(socket:receive())

	if data == bin.pack("H","FFFB01FFFB03FFFD1FFFFD18") then
		local nego1 = bin.pack("H","FFFD01FFFD03FFFB1FFFFA1F003B001DFFF0FFFB18")
		local nego2 = bin.pack("H","FFFA1800787465726D2D323536636F6C6F72FFF0")
		try(socket:send(nego1))
		try(socket:send(nego2))
		data = try(socket:receive())
	end

	if not string.match(data,prompt_regexp) then
		return stdnse.format_output(false,"Not an OSGi shell.")
	end

	try(socket:send(props_cmd .. telnet_eol))
	data = try(socket:receive_buf(prompt_regexp, true))

	props = {}
	for k,v in string.gmatch(data, props_regexp) do
		props[k:gsub("%s+","")] = v
	end

	result["username"] = props["user.name"]
	result["OS Version"] = string.format(
		"%s %s (%s %s endian)", props["os.name"], props["os.version"], props["os.arch"], props["sun.cpu.endian"]
	)
	result["Java Runtime"] = string.format(
		"%s (%s)", props["java.runtime.version"], props["java.runtime.name"]
	)
	result["Java VM"] = string.format(
		"%s (%s)", props["java.vm.version"], props["java.vm.name"]
	)

	try(socket:send(disconnect_cmd .. telnet_eol))
	try(socket:receive_buf("Disconnect from console?([^\r|^\n]*)",true))
	try(socket:send(confirm_cmd .. telnet_eol))
	try(socket:receive())
	socket:close()
	return result
end
