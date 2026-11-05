src_includes = include_directories('.')

stdplus_dep = dependency('stdplus')

executable(
    'ncsi-netlink',
    'argument.cpp',
    'ncsi_netlink_main.cpp',
    'ncsi_util.cpp',
    implicit_include_directories: false,
    include_directories: src_includes,
    dependencies: [
        dependency(
            'CLI11',
            include_type: 'system',
            default_options: ['tests=disabled'],
        ),
        dependency('libnl-3.0'),
        dependency('libnl-genl-3.0'),
        dependency('phosphor-logging'),
        stdplus_dep,
    ],
    install: true,
    install_dir: get_option('bindir'),
)

executable(
    'ncsi-cmd',
    'ncsi_cmd.cpp',
    'ncsi_util.cpp',
    implicit_include_directories: false,
    include_directories: src_includes,
    dependencies: [
        dependency('libnl-3.0'),
        dependency('libnl-genl-3.0'),
        dependency('phosphor-logging'),
        stdplus_dep,
    ],
    install: true,
    install_dir: get_option('bindir'),
)

main_deps = []
main_srcs = []
if get_option('sync-mac')
    main_srcs += ['inventory_mac.cpp']
    main_deps += [dependency('nlohmann_json', include_type: 'system')]
endif

networkd_deps = [
    phosphor_dbus_interfaces_dep,
    dependency('phosphor-logging'),
    networkd_dbus_dep,
    sdbusplus_dep,
    stdplus_dep,
    dependency('libnl-3.0'),
    dependency('libnl-genl-3.0'),
]

conf_header = configure_file(output: 'config.h', configuration: conf_data)

executable(
    'phosphor-garpcontrol',
    conf_header,
    'garp_control_main.cpp',
    'util.cpp',
    'config_parser.cpp',
    'garp_control.cpp',
    implicit_include_directories: false,
    include_directories: src_includes,
    dependencies: networkd_deps,
    install: true,
    install_dir: get_option('bindir'),
)

networkd_extra_srcs = []
if conf_data.get('ENABLE_BOND_SUPPORT') == true
    networkd_extra_srcs += ['bond.cpp']
endif
if conf_data.get('NSUPDATE_SUPPORT') == false
    networkd_extra_srcs += ['hostname_manager.cpp']
endif

networkd_lib = static_library(
    'networkd',
    conf_header,
    'ethernet_interface.cpp',
    'neighbor.cpp',
    'ipaddress.cpp',
    'static_gateway.cpp',
    'netlink.cpp',
    'network_manager.cpp',
    'garp_control.cpp',
    'rtnetlink.cpp',
    'system_configuration.cpp',
    'system_queries.cpp',
    'types.cpp',
    'firewall_configuration.cpp',
    'ncsi_configuration.cpp',
    'ncsi_util.cpp',
    'util.cpp',
    'config_parser.cpp',
    'dhcp_configuration.cpp',
    'dns_updater.cpp',
    'host_interface.cpp',
    networkd_extra_srcs,
    implicit_include_directories: false,
    include_directories: src_includes,
    dependencies: networkd_deps,
)

networkd_dep = declare_dependency(
    sources: conf_header,
    dependencies: networkd_deps,
    include_directories: src_includes,
    link_with: networkd_lib,
)

executable(
    'phosphor-network-manager',
    'network_manager_main.cpp',
    'rtnetlink_server.cpp',
    main_srcs,
    implicit_include_directories: false,
    dependencies: main_deps + [networkd_dep, dependency('sdeventplus')],
    install: true,
    install_dir: get_option('bindir'),
)

if (get_option('hyp-nw-config') == true)
    subdir('ibm')
endif
