-- Match guardd's canonical path for the shield without altering the request.
local function decode_hex(hex)
    return string.char(tonumber(hex, 16))
end

local function shield_path(value)
    if type(value) ~= "string" or #value > 4096 then
        return nil
    end
    local path = value:match("^[^?#]*")
    if path == "" then
        return "/"
    end
    if path:sub(1, 1) == "/" and not path:find("%", 1, true) and
        not path:find("//", 1, true) and not path:find("/.", 1, true) and
        not path:find("[\0-\31\127]") then
        return #path > 1 and path:sub(-1) == "/" and path:sub(1, -2) or path
    end
    path = path:gsub("%%(%x%x)", decode_hex):gsub("[\0-\31\127]", "")
    local segments = {}
    for segment in path:gmatch("[^/]+") do
        if segment == ".." then
            segments[#segments] = nil
        elseif segment ~= "." then
            segments[#segments + 1] = segment
        end
    end
    return "/" .. table.concat(segments, "/")
end

core.register_converters("guardd_shield_path", shield_path)
