#include "neighbor.hpp"

#include "ethernet_interface.hpp"
#include "network_manager.hpp"

#include <phosphor-logging/elog-errors.hpp>
#include <phosphor-logging/elog.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <string>

namespace phosphor
{
namespace network
{

static auto makeObjPath(std::string_view root, stdplus::InAnyAddr addr)
{
    auto ret = sdbusplus::message::object_path(std::string(root));
    stdplus::ToStrHandle<stdplus::ToStr<stdplus::InAnyAddr>> tsh;
    ret /= tsh(addr);
    return ret;
}

Neighbor::Neighbor(sdbusplus::bus_t& bus, const sdbusplus::message::object_path& objRoot,
                   stdplus::PinnedRef<EthernetInterface> parent,
                   stdplus::InAnyAddr addr, stdplus::EtherAddr lladdr,
                   uint8_t prefixLength, State state) :
    Neighbor(bus, makeObjPath(objRoot.str, addr), parent, addr, lladdr,
             prefixLength, state, std::monostate())
{}

Neighbor::Neighbor(sdbusplus::bus_t& bus, sdbusplus::message::object_path objPath,
                   stdplus::PinnedRef<EthernetInterface> parent,
                   stdplus::InAnyAddr addr, stdplus::EtherAddr lladdr,
                   uint8_t prefixLength, State state,
                   std::monostate /*unused*/) :
    NeighborObj(bus, objPath.str.c_str(), NeighborObj::action::defer_emit), parent(parent),
    objPath(objPath)
{
    NeighborObj::ipAddress(stdplus::toStr(addr), true);
    NeighborObj::macAddress(stdplus::toStr(lladdr), true);
    NeighborObj::prefixLength(prefixLength, true);
    NeighborObj::state(state, true);
    emit_object_added();
}

void Neighbor::delete_()
{
    auto& neighbors = parent.get().staticNeighbors;
    std::unique_ptr<Neighbor> ptr;
    for (auto it = neighbors.begin(); it != neighbors.end(); ++it)
    {
        if (it->second.get() == this)
        {
            ptr = std::move(it->second);
            neighbors.erase(it);
            break;
        }
    }

    parent.get().writeConfigurationFile();
    parent.get().manager.get().reloadConfigs();

#ifdef AMI_IP_ADVANCED_ROUTING_SUPPORT
    if (auto ipv4 = this->ipAddress().find("."); ipv4 != std::string::npos)
    {
        execute("/usr/bin/ipv4-advanced-route.sh", "ipv4-advanced-route.sh",
                parent.get().interfaceName().c_str(), "DOWN");
    }
    else
    {
        execute("/usr/bin/ipv6-advanced-route.sh", "ipv6-advanced-route.sh",
                parent.get().interfaceName().c_str(), "DOWN");
    }
#endif
}

using sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
using REASON =
    phosphor::logging::xyz::openbmc_project::Common::NotAllowed::REASON;
using phosphor::logging::elog;

std::string Neighbor::ipAddress(std::string /*ipAddress*/)
{
    elog<NotAllowed>(REASON("Property update is not allowed"));
}

std::string Neighbor::macAddress(std::string /*macAddress*/)
{
    elog<NotAllowed>(REASON("Property update is not allowed"));
}

Neighbor::State Neighbor::state(State /*state*/)
{
    elog<NotAllowed>(REASON("Property update is not allowed"));
}

uint8_t Neighbor::prefixLength(uint8_t /*prefixLength*/)
{
    elog<NotAllowed>(REASON("Property update is not allowed"));
}

} // namespace network
} // namespace phosphor
