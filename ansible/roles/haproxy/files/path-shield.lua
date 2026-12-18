-- Match guardd's canonical path for the shield without altering the request.
local function shield_path(value)
    if type(value) ~= "string" then
        return "/"
    end
    local path = value:match("^[^?#]*")
    path = path:gsub("%%(%x%x)", function(hex)
        return string.char(tonumber(hex, 16))
    end):gsub("[\0-\31\127]", "")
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
