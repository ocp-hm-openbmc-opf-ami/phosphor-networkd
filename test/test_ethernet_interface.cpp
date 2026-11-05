#include "config_parser.hpp"
#include "ipaddress.hpp"
#include "mock_ethernet_interface.hpp"
#include "static_gateway.hpp"
#include "test_network_manager.hpp"

#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>

#include <sdbusplus/bus.hpp>
#include <stdplus/gtest/tmp.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <fstream>
#include <iterator>
#include <string_view>

#include <gtest/gtest.h>

namespace phosphor
{
namespace network
{

using sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
using std::literals::string_literals::operator""s;
using std::literals::string_view_literals::operator""sv;
using testing::Key;
using testing::UnorderedElementsAre;
using stdplus::operator""_sub;

#if ENABLE_BOND_SUPPORT && defined(TEST_ENABLED)
class TestPrimaryBond : public Bond
{
  public:
    using Bond::Bond;
    std::string primaryName;

  protected:
    std::string readPrimary() override
    {
        return primaryName;
    }
};
#endif

class TestEthernetInterface : public stdplus::gtest::TestWithTmp
{
  public:
    stdplus::Pinned<sdbusplus::bus_t> bus;
    std::filesystem::path confDir;
    TestManager manager;
    MockEthernetInterface interface;
    TestEthernetInterface() :
        bus(sdbusplus::bus::new_default()), confDir(CaseTmpDir()),
        manager(bus, "/xyz/openbmc_test/network", confDir),
        interface(makeInterface(bus, manager, confDir))
    {}

    static MockEthernetInterface makeInterface(
        stdplus::PinnedRef<sdbusplus::bus_t> bus, TestManager& manager,
        const std::filesystem::path& confDir)
    {
        AllIntfInfo info{InterfaceInfo{
            .type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "test0"}};
        auto confPath = confDir / "00-bmc-test0.network";
        {
            std::ofstream configFile(confPath);
            configFile << "[Network]\nDHCP=no\nIPv6AcceptRA=no\n"
                          "[DHCPv4]\nUseDNS=false\n"
                          "[DHCPv6]\nUseDNS=false\n";
        }
        manager.intfInfo.emplace(1, info);
        return {bus, manager, info, "/xyz/openbmc_test/network"sv,
                config::Parser(confPath)};
    }

    auto createIPObject(IP::Protocol addressType, const std::string& ipaddress,
                        uint8_t subnetMask)
    {
        return interface.ip(addressType, ipaddress, subnetMask, "");
    }

    auto createStaticGatewayObject(const std::string& gateway,
                                   IP::Protocol protocol)
    {
        return interface.staticGateway(gateway, protocol);
    }

#if ENABLE_BOND_SUPPORT && defined(TEST_ENABLED)
    auto makeGatewayMigrationBond()
    {
        AllIntfInfo info{InterfaceInfo{
            .type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "bond0"}};
        manager.intfInfo.emplace(2, info);
        auto bond = std::make_unique<MockEthernetInterface>(
            bus, manager, info, "/xyz/openbmc_test/network"sv, config::Parser());
        bond->EthernetInterfaceIntf::ipv4Enable(true);
        bond->EthernetInterfaceIntf::ipv6Enable(true);
        return bond;
    }

    auto configurationSnapshot()
    {
        std::map<std::filesystem::path, std::string> files;
        for (const auto& entry :
             std::filesystem::recursive_directory_iterator(confDir))
        {
            if (entry.is_regular_file())
            {
                std::ifstream file(entry.path(), std::ios::binary);
                files.emplace(entry.path(),
                              std::string(std::istreambuf_iterator<char>(file),
                                          std::istreambuf_iterator<char>()));
            }
        }
        return files;
    }

    void rejectBondDeletionWithoutPrimary(const std::string& primaryName)
    {
        auto bond = makeGatewayMigrationBond();
        bond->addStaticGateway(
            {.gateway = "192.0.2.1", .protocol = "IPv4"});
        bond->addStaticGateway(
            {.gateway = "2001:db8::1", .protocol = "IPv6"});
        bond->ipv4IndexUsedList.at(0) = "192.0.2.10";
        bond->ipv6IndexUsedList.at(0) = "2001:db8::10";
        auto* owner = bond.get();
        auto* gateway4 = bond->staticGateways.at("192.0.2.1").get();
        auto* gateway6 = bond->staticGateways.at("2001:db8::1").get();
        const auto gateway4Path = gateway4->getObjPath();
        const auto gateway6Path = gateway6->getObjPath();
        const auto ipv4Indices = bond->ipv4IndexUsedList;
        const auto ipv6Indices = bond->ipv6IndexUsedList;
        manager.interfaces.emplace("bond0", std::move(bond));
        manager.interfacesByIdx.emplace(2, owner);
        const auto indexed = manager.interfacesByIdx;
        const auto ignored = manager.ignoredIntf;
        const auto infoCount = manager.intfInfo.size();
        const auto bondInfo = manager.intfInfo.at(2).intf;
        const auto files = configurationSnapshot();
        TestPrimaryBond deletion(bus, "/xyz/openbmc_test/network/bond0"sv,
                                 *owner, "test0", 1,
                                 Bond::Mode::ActiveBackup);
        deletion.primaryName = primaryName;
        EXPECT_CALL(manager.mockReload, schedule()).Times(0);

        EXPECT_THROW(
            deletion.delete_(),
            sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure);

        ASSERT_EQ(1, manager.interfaces.size());
        ASSERT_TRUE(manager.interfaces.contains("bond0"));
        ASSERT_EQ(owner, manager.interfaces.at("bond0").get());
        EXPECT_EQ(indexed, manager.interfacesByIdx);
        EXPECT_EQ(ignored, manager.ignoredIntf);
        ASSERT_EQ(infoCount, manager.intfInfo.size());
        ASSERT_TRUE(manager.intfInfo.contains(2));
        EXPECT_EQ(bondInfo, manager.intfInfo.at(2).intf);
        ASSERT_EQ(2, owner->staticGateways.size());
        ASSERT_TRUE(owner->staticGateways.contains("192.0.2.1"));
        ASSERT_TRUE(owner->staticGateways.contains("2001:db8::1"));
        ASSERT_EQ(gateway4, owner->staticGateways.at("192.0.2.1").get());
        ASSERT_EQ(gateway6, owner->staticGateways.at("2001:db8::1").get());
        EXPECT_EQ(gateway4Path, gateway4->getObjPath());
        EXPECT_EQ(gateway6Path, gateway6->getObjPath());
        EXPECT_EQ(IP::Protocol::IPv4, gateway4->protocolType());
        EXPECT_EQ(IP::Protocol::IPv6, gateway6->protocolType());
        EXPECT_EQ(ipv4Indices, owner->ipv4IndexUsedList);
        EXPECT_EQ(ipv6Indices, owner->ipv6IndexUsedList);
        EXPECT_EQ(files, configurationSnapshot());
    }
#endif

    void setNtpServers()
    {
        ServerList ntpServers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
        interface.EthernetInterfaceIntf::ntpServers(ntpServers);
    }

    ServerList getNtpServers()
    {
        return interface.EthernetInterfaceIntf::ntpServers();
    }
};

TEST_F(TestEthernetInterface, Fields)
{
    EXPECT_EQ(0, interface.mtu());
    EXPECT_EQ("", interface.macAddress());
    EXPECT_FALSE(interface.linkUp());

    constexpr stdplus::EtherAddr mac{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    constexpr unsigned mtu = 150;

    AllIntfInfo info{InterfaceInfo{
        .type = ARPHRD_ETHER,
        .idx = 2,
        .flags = IFF_RUNNING,
        .name = "test1",
        .mac = mac,
        .mtu = mtu}};
    MockEthernetInterface intf(
        bus, manager, info, "/xyz/openbmc_test/network"sv,
        config::Parser());

    EXPECT_EQ(mtu, intf.mtu());
    EXPECT_EQ(stdplus::toStr(mac), intf.macAddress());
    EXPECT_TRUE(intf.linkUp());
}

TEST_F(TestEthernetInterface, NoIPaddress)
{
    EXPECT_TRUE(interface.addrs.empty());
}

TEST_F(TestEthernetInterface, AddIPAddress)
{
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "127.0.0.1", 16),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "127.0.0.1", 32),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "192.168.1.1", 0),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv6, "::1", 64),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv6, "::", 128),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv6, "fe80::1", 0),
                 InvalidArgument);

    createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    EXPECT_THAT(interface.addrs,
                UnorderedElementsAre(Key("10.10.10.10/16"_sub)));
}

TEST_F(TestEthernetInterface, AddMultipleAddress)
{
    createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "20.20.20.20", 16),
                 InvalidArgument);
    EXPECT_THAT(interface.addrs,
                UnorderedElementsAre(Key("10.10.10.10/16"_sub)));
}

TEST_F(TestEthernetInterface, DeleteIPAddress)
{
    createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    interface.addrs.at("10.10.10.10/16"_sub)->delete_();
    EXPECT_TRUE(interface.addrs.empty());
}

TEST_F(TestEthernetInterface, DeleteNonStaticIPv4AddressAllowed)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;
    interface.EthernetInterfaceIntf::dhcp4(true);
    interface.EthernetInterfaceIntf::dhcp6(true);
    interface.addAddr({.ifidx = 1,
                       .ifaddr = "10.10.10.10/16"_sub,
                       .scope = RT_SCOPE_UNIVERSE,
                       .flags = 0});

    auto& addr = interface.addrs.at("10.10.10.10/16"_sub);
    EXPECT_EQ(IP::AddressOrigin::DHCP, addr->origin());
    EXPECT_CALL(manager.mockReload, schedule());
    EXPECT_NO_THROW(addr->delete_());
    EXPECT_TRUE(interface.addrs.empty());
}

TEST_F(TestEthernetInterface, DeleteNonStaticIPv6AddressAllowed)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;
    interface.EthernetInterfaceIntf::dhcp4(true);
    interface.EthernetInterfaceIntf::dhcp6(true);
    interface.addAddr({.ifidx = 1,
                       .ifaddr = "2001:db8::1/64"_sub,
                       .scope = RT_SCOPE_UNIVERSE,
                       .flags = 0});

    // IFA_F_NOPREFIXROUTE | IFA_F_MANAGETEMPADDR → addAddr() hits the explicit
    // SLAAC branch, assigning AddressOrigin::SLAAC regardless of
    // dhcpIsEnabled().
    interface.addAddr({.ifidx = 1,
                       .ifaddr = "2001:db8::2/64"_sub,
                       .scope = RT_SCOPE_UNIVERSE,
                       .flags = IFA_F_NOPREFIXROUTE | IFA_F_MANAGETEMPADDR});

    auto& dhcpAddr = interface.addrs.at("2001:db8::1/64"_sub);
    auto& slaacAddr = interface.addrs.at("2001:db8::2/64"_sub);

    EXPECT_EQ(IP::AddressOrigin::DHCP, dhcpAddr->origin());
    EXPECT_EQ(IP::AddressOrigin::SLAAC, slaacAddr->origin());
    EXPECT_CALL(manager.mockReload, schedule()).Times(2);
    EXPECT_NO_THROW(dhcpAddr->delete_());
    EXPECT_NO_THROW(slaacAddr->delete_());
    EXPECT_TRUE(interface.addrs.empty());
}

TEST_F(TestEthernetInterface, CheckObjectPath)
{
    auto path = createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    EXPECT_EQ(path.parent_path(), "/xyz/openbmc_test/network/test0");
    EXPECT_EQ(path.filename(), "10.10.10.10/16");
}

TEST_F(TestEthernetInterface, addStaticNameServers)
{
    ServerList servers = {"9.1.1.1", "9.2.2.2", "9.3.3.3"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNameServers(servers);
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers, parser.map.getValueStrings("Network", "DNS"));
}

TEST_F(TestEthernetInterface, getDynamicNameServers)
{
    ServerList servers = {"9.1.1.1", "9.2.2.2", "9.3.3.3"};
    EXPECT_CALL(interface, getNameServerFromResolvd())
        .WillRepeatedly(testing::Return(servers));
    EXPECT_EQ(interface.getNameServerFromResolvd(), servers);
}

TEST_F(TestEthernetInterface, addStaticNTPServers)
{
    ServerList servers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers);
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addNTPServers)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;
    ServerList servers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
    EXPECT_THROW(interface.ntpServers(servers), NotAllowed);
}

TEST_F(TestEthernetInterface, getNTPServers)
{
    ServerList servers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
    setNtpServers();
    EXPECT_EQ(getNtpServers(), servers);
}

TEST_F(TestEthernetInterface, addGateway)
{
    interface.defaultGateway("");
    EXPECT_EQ(interface.defaultGateway(), "");
    interface.defaultGateway("0.0.0.0");
    EXPECT_EQ(interface.defaultGateway(), "");
    std::string gateway = "10.3.3.3";
    interface.defaultGateway(gateway);
    EXPECT_EQ(interface.defaultGateway(), gateway);
    EXPECT_THROW(interface.defaultGateway6("127.0.0.10"), InvalidArgument);
    EXPECT_THROW(interface.defaultGateway6("0.0.0.0"), InvalidArgument);
    EXPECT_THROW(interface.defaultGateway6("224.1.0.0"), InvalidArgument);
    EXPECT_EQ(interface.defaultGateway(), gateway);
}

TEST_F(TestEthernetInterface, addGateway6)
{
    std::string gateway6 = "2600::1";
    interface.defaultGateway6(gateway6);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    EXPECT_THROW(interface.defaultGateway6("::1"), InvalidArgument);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    EXPECT_THROW(interface.defaultGateway6("2001:db8::1"), InvalidArgument);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    EXPECT_THROW(interface.defaultGateway6("fe80::1"), InvalidArgument);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    interface.defaultGateway6(gateway6);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    interface.defaultGateway6("");
    EXPECT_EQ(interface.defaultGateway6(), "");
    interface.defaultGateway6("::");
    EXPECT_EQ(interface.defaultGateway6(), "");
}

TEST_F(TestEthernetInterface, StaticGatewayRejectsDisabledIPv4)
{
    using NotAllowed = StaticGatewayNotAllowed;
    interface.EthernetInterfaceIntf::ipv4Enable(false);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    EXPECT_CALL(manager.mockReload, schedule()).Times(1);
    createStaticGatewayObject("2001:db8::1", IP::Protocol::IPv6);

    EXPECT_THROW(createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4),
                 NotAllowed);
    EXPECT_EQ(1, interface.staticGateways.size());
    EXPECT_FALSE(interface.staticGateways.contains("192.0.2.1"));
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(parser.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("2001:db8::1"));
}

TEST_F(TestEthernetInterface, StaticGatewayRejectsDisabledIPv6)
{
    using NotAllowed = StaticGatewayNotAllowed;
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(false);
    EXPECT_CALL(manager.mockReload, schedule()).Times(1);
    createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4);

    EXPECT_THROW(createStaticGatewayObject("2001:db8::1", IP::Protocol::IPv6),
                 NotAllowed);
    EXPECT_EQ(1, interface.staticGateways.size());
    EXPECT_FALSE(interface.staticGateways.contains("2001:db8::1"));
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(parser.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1"));
}

TEST_F(TestEthernetInterface, StaticGatewayRewriteSuppressesDisabledIPv4)
{
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    EXPECT_CALL(manager.mockReload, schedule()).Times(4);
    createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4);
    createStaticGatewayObject("192.0.2.2", IP::Protocol::IPv4);
    createStaticGatewayObject("2001:db8::1", IP::Protocol::IPv6);
    createStaticGatewayObject("2001:db8::2", IP::Protocol::IPv6);
    config::Parser before((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(before.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));

    interface.EthernetInterfaceIntf::ipv4Enable(false);
    interface.writeConfigurationFile();
    config::Parser after((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(after.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("2001:db8::1", "2001:db8::2"));
    EXPECT_THAT(after.map.getValueStrings("Route", "GatewayOnLink"),
                UnorderedElementsAre("true", "true"));
    EXPECT_EQ(4, interface.staticGateways.size());

    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.writeConfigurationFile();
    config::Parser restored((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(restored.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));
}

TEST_F(TestEthernetInterface, StaticGatewayRewriteSuppressesDisabledIPv6)
{
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    EXPECT_CALL(manager.mockReload, schedule()).Times(4);
    createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4);
    createStaticGatewayObject("192.0.2.2", IP::Protocol::IPv4);
    createStaticGatewayObject("2001:db8::1", IP::Protocol::IPv6);
    createStaticGatewayObject("2001:db8::2", IP::Protocol::IPv6);
    config::Parser before((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(before.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));

    interface.EthernetInterfaceIntf::ipv6Enable(false);
    interface.writeConfigurationFile();
    config::Parser after((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(after.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2"));
    EXPECT_THAT(after.map.getValueStrings("Route", "GatewayOnLink"),
                UnorderedElementsAre("true", "true"));
    EXPECT_EQ(4, interface.staticGateways.size());

    interface.EthernetInterfaceIntf::ipv6Enable(true);
    interface.writeConfigurationFile();
    config::Parser restored((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(restored.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));
}

TEST_F(TestEthernetInterface, DHCPEnabled)
{
    EXPECT_CALL(manager.mockReload, schedule())
        .WillRepeatedly(testing::Return());

    using DHCPConf = EthernetInterfaceIntf::DHCPConf;
    auto test = [&](DHCPConf conf, bool dhcp4, bool dhcp6, bool ra) {
        EXPECT_EQ(conf, interface.dhcpEnabled());
        EXPECT_EQ(dhcp4, interface.dhcp4());
        EXPECT_EQ(dhcp6, interface.dhcp6());
        EXPECT_EQ(ra, interface.ipv6AcceptRA());
    };
    test(DHCPConf::none, /*dhcp4=*/false, /*dhcp6=*/false, /*ra=*/false);

    auto set_test = [&](DHCPConf conf, bool dhcp4, bool dhcp6, bool ra) {
        EXPECT_EQ(conf, interface.dhcpEnabled(conf));
        interface.EthernetInterfaceIntf::ipv6AcceptRA(ra);
        test(conf, dhcp4, dhcp6, ra);
    };
    set_test(DHCPConf::none, /*dhcp4=*/false, /*dhcp6=*/false, /*ra=*/false);
    set_test(DHCPConf::v4, /*dhcp4=*/true, /*dhcp6=*/false, /*ra=*/false);
    set_test(DHCPConf::v6stateless, /*dhcp4=*/false, /*dhcp6=*/false,
             /*ra=*/true);
    set_test(DHCPConf::v6, /*dhcp4=*/false, /*dhcp6=*/true, /*ra=*/true);
    set_test(DHCPConf::v4v6stateless, /*dhcp4=*/true, /*dhcp6=*/false,
             /*ra=*/true);
    set_test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/true);

    auto ind_test = [&](DHCPConf conf, bool dhcp4, bool dhcp6, bool ra) {
        EXPECT_EQ(dhcp4, interface.dhcp4(dhcp4));
        EXPECT_EQ(dhcp6, interface.dhcp6(dhcp6));
        EXPECT_EQ(ra, interface.ipv6AcceptRA(ra));
        test(conf, dhcp4, dhcp6, ra);
    };
    ind_test(DHCPConf::none, /*dhcp4=*/false, /*dhcp6=*/false, /*ra=*/false);
    ind_test(DHCPConf::v4, /*dhcp4=*/true, /*dhcp6=*/false, /*ra=*/false);
    ind_test(DHCPConf::v6stateless, /*dhcp4=*/false, /*dhcp6=*/false,
             /*ra=*/true);
    ind_test(DHCPConf::v6, /*dhcp4=*/false, /*dhcp6=*/true, /*ra=*/false);
    set_test(DHCPConf::v6, /*dhcp4=*/false, /*dhcp6=*/true, /*ra=*/true);
    ind_test(DHCPConf::v4v6stateless, /*dhcp4=*/true, /*dhcp6=*/false,
             /*ra=*/true);
    ind_test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/false);
    set_test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/true);
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidIPv4)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"10.1.1.1", "10.2.2.2"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Try to set invalid IPv4 with negative octets
    ServerList invalidServers = {"-8.-8.-8.-8"};
    EXPECT_THROW(interface.staticNTPServers(invalidServers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidIPv4_OutOfRange)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"8.8.8.8"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Try to set invalid IPv4 out of range
    ServerList invalidServers = {"256.256.256.256"};
    EXPECT_THROW(interface.staticNTPServers(invalidServers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidSpecialChar)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"pool.ntp.org"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Test with @ symbol
    ServerList servers1 = {"ntp@server.com"};
    EXPECT_THROW(interface.staticNTPServers(servers1), InvalidArgument);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser1.map.getValueStrings("Network", "NTP"));

    // Test with ! symbol
    ServerList servers2 = {"ntp!server.com"};
    EXPECT_THROW(interface.staticNTPServers(servers2), InvalidArgument);
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser2.map.getValueStrings("Network", "NTP"));

    // Test with underscore
    ServerList servers3 = {"ntp_server.com"};
    EXPECT_THROW(interface.staticNTPServers(servers3), InvalidArgument);
    config::Parser parser3((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser3.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidHyphens)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"time.google.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Leading hyphen
    ServerList servers1 = {"-ntp.example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers1), InvalidArgument);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser1.map.getValueStrings("Network", "NTP"));

    // Trailing hyphen
    ServerList servers2 = {"ntp-.example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers2), InvalidArgument);
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser2.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidDots)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"1.1.1.1"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Leading dot
    ServerList servers1 = {".ntp.example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers1), InvalidArgument);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser1.map.getValueStrings("Network", "NTP"));

    // Trailing dot
    ServerList servers2 = {"ntp.example.com."};
    ServerList servers_remove_trail_dot = {"ntp.example.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers_remove_trail_dot);

    // Double dot
    ServerList servers3 = {"ntp..example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers3), InvalidArgument);
    config::Parser parser3((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers_remove_trail_dot,
              parser3.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_MixedValidInvalid)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"9.9.9.9"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Mix of valid and invalid - should reject all
    ServerList servers = {"pool.ntp.org", "invalid@server.com", "8.8.8.8"};
    EXPECT_THROW(interface.staticNTPServers(servers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_ValidAfterInvalid)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set initial valid servers
    ServerList initialServers = {"1.2.3.4"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(initialServers);

    // Try invalid
    ServerList invalidServers = {"-8.-8.-8.-8"};
    EXPECT_THROW(interface.staticNTPServers(invalidServers), InvalidArgument);

    // Verify initial servers still in config
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(initialServers, parser1.map.getValueStrings("Network", "NTP"));

    // Then set valid servers - should succeed
    ServerList validServers = {"pool.ntp.org", "8.8.8.8"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Verify valid servers were set in config
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser2.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_EmptyString)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"time.nist.gov"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    ServerList servers = {""};
    EXPECT_THROW(interface.staticNTPServers(servers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_TooLong)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"ntp.ubuntu.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Create a string longer than 253 characters
    std::string longServer(254, 'a');
    longServer += ".com";
    ServerList servers = {longServer};
    EXPECT_THROW(interface.staticNTPServers(servers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_ValidEdgeCases)
{
    // 63 character label (maximum valid)
    std::string validLabel(63, 'a');
    validLabel += ".example.com";
    ServerList servers1 = {validLabel};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers1);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers1, parser1.map.getValueStrings("Network", "NTP"));

    // Mixed case
    ServerList servers2 = {"NTP.Example.COM"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers2);
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers2, parser2.map.getValueStrings("Network", "NTP"));

    // Hyphen in middle
    ServerList servers3 = {"ntp-server.example.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers3);
    config::Parser parser3((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers3, parser3.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, VLANCreationWithoutParentShouldThrow)
{
    // Test that creating a VLAN without a parent interface throws an exception
    AllIntfInfo info{InterfaceInfo{
        .type = ARPHRD_ETHER,
        .idx = 0,
        .flags = 0,
        .name = "test0.100",
        .parent_idx = std::nullopt, // Missing parent interface!
        .vlan_id = 100}};

    // Should throw std::runtime_error with message "Missing parent link"
    EXPECT_THROW(
        MockEthernetInterface(bus, manager, info, "/xyz/openbmc_test/network"s,
                              config::Parser()),
        std::runtime_error);
}

#if ENABLE_BOND_SUPPORT && defined(TEST_ENABLED)
TEST_F(TestEthernetInterface, BondDeletionRejectsEmptyPrimaryPreservingOwner)
{
    rejectBondDeletionWithoutPrimary("");
}

TEST_F(TestEthernetInterface, BondDeletionRejectsAbsentPrimaryPreservingOwner)
{
    rejectBondDeletionWithoutPrimary("missing0");
}

TEST_F(TestEthernetInterface, StaticGatewayRejectsBondSlavePreservingState)
{
    using NotAllowed = StaticGatewayNotAllowed;
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    interface.addStaticGateway({.gateway = "192.0.2.1", .protocol = "IPv4"});
    auto bond = makeGatewayMigrationBond();
    bond->addStaticGateway({.gateway = "2001:db8::1", .protocol = "IPv6"});
    auto* owner = bond.get();
    auto* slaveGateway = interface.staticGateways.at("192.0.2.1").get();
    auto* bondGateway = bond->staticGateways.at("2001:db8::1").get();
    const auto slavePath = slaveGateway->getObjPath();
    const auto bondPath = bondGateway->getObjPath();
    manager.interfaces.emplace("bond0", std::move(bond));
    interface.writeConfigurationFile();
    owner->writeConfigurationFile();
    const auto files = configurationSnapshot();
    EXPECT_CALL(manager.mockReload, schedule()).Times(0);

    EXPECT_THROW(createStaticGatewayObject("192.0.2.2", IP::Protocol::IPv4),
                 NotAllowed);
    EXPECT_THROW(createStaticGatewayObject("2001:db8::2", IP::Protocol::IPv6),
                 NotAllowed);
    EXPECT_THROW(createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4),
                 NotAllowed);

    ASSERT_EQ(1, interface.staticGateways.size());
    ASSERT_TRUE(interface.staticGateways.contains("192.0.2.1"));
    ASSERT_EQ(slaveGateway, interface.staticGateways.at("192.0.2.1").get());
    EXPECT_EQ(slavePath, slaveGateway->getObjPath());
    EXPECT_EQ("192.0.2.1", slaveGateway->gateway());
    EXPECT_EQ(IP::Protocol::IPv4, slaveGateway->protocolType());
    ASSERT_EQ(owner, manager.interfaces.at("bond0").get());
    ASSERT_EQ(1, owner->staticGateways.size());
    ASSERT_TRUE(owner->staticGateways.contains("2001:db8::1"));
    ASSERT_EQ(bondGateway, owner->staticGateways.at("2001:db8::1").get());
    EXPECT_EQ(bondPath, bondGateway->getObjPath());
    EXPECT_EQ("2001:db8::1", bondGateway->gateway());
    EXPECT_EQ(IP::Protocol::IPv6, bondGateway->protocolType());
    EXPECT_EQ(files, configurationSnapshot());
    config::Parser slave((confDir / "00-bmc-test0.network").native());
    EXPECT_TRUE(slave.map.getValueStrings("Route", "Gateway").empty());
}

TEST_F(TestEthernetInterface, StaticGatewayRejectionsUseTransportErrorChannel)
{
    using NativeNotAllowed =
        sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
    auto bond = makeGatewayMigrationBond();
    auto* owner = bond.get();
    manager.interfaces.emplace("bond0", std::move(bond));
    interface.writeConfigurationFile();
    owner->writeConfigurationFile();
    const auto files = configurationSnapshot();
    EXPECT_CALL(manager.mockReload, schedule()).Times(2);

    auto reject = [&](const std::string& gateway, IP::Protocol protocol) {
        bool handled = false;
        try
        {
            interface.staticGateway(gateway, protocol);
        }
        catch (const sdbusplus::internal_exception_t& error)
        {
            handled = true;
            sd_bus_error reply = SD_BUS_ERROR_NULL;
            EXPECT_LT(error.set_error(bus.get().getInterface(), &reply), 0);
            EXPECT_STREQ(NativeNotAllowed::errName, reply.name);
            EXPECT_STREQ(NativeNotAllowed::errDesc, reply.message);
            sd_bus_error_free(&reply);
            EXPECT_EQ(NativeNotAllowed{}.get_errno(), error.get_errno());
        }
        EXPECT_TRUE(handled);
        EXPECT_TRUE(interface.staticGateways.empty());
        EXPECT_TRUE(owner->staticGateways.empty());
        EXPECT_EQ(files, configurationSnapshot());
    };

    interface.EthernetInterfaceIntf::ipv4Enable(false);
    interface.EthernetInterfaceIntf::ipv6Enable(false);
    reject("192.0.2.1", IP::Protocol::IPv4);
    reject("2001:db8::1", IP::Protocol::IPv6);
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    reject("192.0.2.1", IP::Protocol::IPv4);

    owner->staticGateway("192.0.2.1", IP::Protocol::IPv4);
    owner->staticGateway("2001:db8::1", IP::Protocol::IPv6);
    config::Parser rewritten((confDir / "00-bmc-bond0.network").native());
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "2001:db8::1"));
}

TEST_F(TestEthernetInterface, StaticGatewayCreationOnBondSerializesBothFamilies)
{
    auto bond = makeGatewayMigrationBond();
    auto* owner = bond.get();
    manager.interfaces.emplace("bond0", std::move(bond));
    EXPECT_CALL(manager.mockReload, schedule()).Times(2);

    const auto ipv4Path = owner->staticGateway("192.0.2.1", IP::Protocol::IPv4);
    const auto ipv6Path = owner->staticGateway("2001:db8::1", IP::Protocol::IPv6);

    ASSERT_EQ(2, owner->staticGateways.size());
    EXPECT_EQ(ipv4Path, owner->staticGateways.at("192.0.2.1")->getObjPath());
    EXPECT_EQ(ipv6Path, owner->staticGateways.at("2001:db8::1")->getObjPath());
    EXPECT_TRUE(interface.staticGateways.empty());
    config::Parser rewritten((confDir / "00-bmc-bond0.network").native());
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "2001:db8::1"));
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "GatewayOnLink"),
                UnorderedElementsAre("true", "true"));
}

TEST_F(TestEthernetInterface, StaticGatewaysMigrateFromSlaveToBond)
{
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    auto bond = makeGatewayMigrationBond();
    EXPECT_CALL(manager.mockReload, schedule()).Times(8);
    createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4);
    createStaticGatewayObject("192.0.2.2", IP::Protocol::IPv4);
    createStaticGatewayObject("2001:db8::1", IP::Protocol::IPv6);
    createStaticGatewayObject("2001:db8::2", IP::Protocol::IPv6);

    interface.migrateStaticGateways(*bond);
    EXPECT_TRUE(interface.staticGateways.empty());
    ASSERT_EQ(4, bond->staticGateways.size());
    for (const auto& [address, gateway] : bond->staticGateways)
    {
        auto expected = sdbusplus::message::object_path("/xyz/openbmc_test/network/bond0");
        expected /= address;
        EXPECT_EQ(expected, gateway->getObjPath());
        EXPECT_EQ(address.find(':') == std::string::npos ? IP::Protocol::IPv4
                                                        : IP::Protocol::IPv6,
                  gateway->protocolType());
    }
    bond->staticNTPServers({"192.0.2.123"});
    config::Parser rewritten((confDir / "00-bmc-bond0.network").native());
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "GatewayOnLink"),
                UnorderedElementsAre("true", "true", "true", "true"));

    bond->staticGateways.at("192.0.2.1")->delete_();
    bond->staticGateways.at("2001:db8::1")->delete_();
    EXPECT_EQ(2, bond->staticGateways.size());
    EXPECT_FALSE(bond->staticGateways.contains("192.0.2.1"));
    EXPECT_FALSE(bond->staticGateways.contains("2001:db8::1"));
    config::Parser deleted((confDir / "00-bmc-bond0.network").native());
    EXPECT_THAT(deleted.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.2", "2001:db8::2"));
    bond->staticNTPServers({"192.0.2.124"});
    config::Parser after((confDir / "00-bmc-bond0.network").native());
    EXPECT_THAT(after.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.2", "2001:db8::2"));
    config::Parser slave((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(slave.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));
    EXPECT_TRUE(interface.staticGateways.empty());
}

TEST_F(TestEthernetInterface, StaticGatewaysRestoreFromBondToPrimary)
{
    interface.EthernetInterfaceIntf::ipv4Enable(true);
    interface.EthernetInterfaceIntf::ipv6Enable(true);
    auto bond = makeGatewayMigrationBond();
    EXPECT_CALL(manager.mockReload, schedule()).Times(10);
    createStaticGatewayObject("192.0.2.1", IP::Protocol::IPv4);
    createStaticGatewayObject("192.0.2.2", IP::Protocol::IPv4);
    createStaticGatewayObject("2001:db8::1", IP::Protocol::IPv6);
    createStaticGatewayObject("2001:db8::2", IP::Protocol::IPv6);
    interface.migrateStaticGateways(*bond);
    bond->staticGateway("192.0.2.3", IP::Protocol::IPv4);
    bond->staticGateway("2001:db8::3", IP::Protocol::IPv6);
    interface.addStaticGateway({.gateway = "192.0.2.1", .protocol = "IPv4"});
    interface.addStaticGateway({.gateway = "192.0.2.99", .protocol = "IPv4"});

    bond->migrateStaticGateways(interface);
    EXPECT_TRUE(bond->staticGateways.empty());
    ASSERT_EQ(6, interface.staticGateways.size());
    EXPECT_FALSE(interface.staticGateways.contains("192.0.2.99"));
    for (const auto& [address, gateway] : interface.staticGateways)
    {
        auto expected = sdbusplus::message::object_path("/xyz/openbmc_test/network/test0");
        expected /= address;
        EXPECT_EQ(expected, gateway->getObjPath());
        EXPECT_EQ(address.find(':') == std::string::npos ? IP::Protocol::IPv4
                                                        : IP::Protocol::IPv6,
                  gateway->protocolType());
    }
    bond.reset();
    interface.staticNTPServers({"192.0.2.123"});
    config::Parser rewritten((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2", "192.0.2.3",
                                     "2001:db8::1", "2001:db8::2",
                                     "2001:db8::3"));
    EXPECT_THAT(rewritten.map.getValueStrings("Route", "GatewayOnLink"),
                UnorderedElementsAre("true", "true", "true",
                                     "true", "true", "true"));
    interface.staticGateways.at("192.0.2.3")->delete_();
    interface.staticGateways.at("2001:db8::3")->delete_();
    EXPECT_EQ(4, interface.staticGateways.size());
    EXPECT_FALSE(interface.staticGateways.contains("192.0.2.3"));
    EXPECT_FALSE(interface.staticGateways.contains("2001:db8::3"));
    config::Parser deleted((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(deleted.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));
    interface.staticNTPServers({"192.0.2.124"});
    config::Parser after((confDir / "00-bmc-test0.network").native());
    EXPECT_THAT(after.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2",
                                     "2001:db8::1", "2001:db8::2"));
    config::Parser formerBond((confDir / "00-bmc-bond0.network").native());
    EXPECT_THAT(formerBond.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.0.2.1", "192.0.2.2", "192.0.2.3",
                                     "2001:db8::1", "2001:db8::2",
                                     "2001:db8::3"));
}
#endif

#if ENABLE_BOND_SUPPORT
TEST(TestEthernetInterfaceBondMacLogic, UsesBondPathWhenTargetIsBond0)
{
    EXPECT_TRUE(shouldApplyBondMacOnBond0("bond0", "eth0"));
}

TEST(TestEthernetInterfaceBondMacLogic, UsesBondPathWhenTargetIsActiveSlave)
{
    EXPECT_TRUE(shouldApplyBondMacOnBond0("eth0", "eth0"));
}

TEST(TestEthernetInterfaceBondMacLogic,
     UsesSlaveBackupPathWhenTargetIsInactiveSlave)
{
    EXPECT_FALSE(shouldApplyBondMacOnBond0("eth1", "eth0"));
}
#endif

} // namespace network
} // namespace phosphor
