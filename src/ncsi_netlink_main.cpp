/**
 * Copyright © 2018 IBM Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "ncsi_util.hpp"

#include <CLI/CLI.hpp>
#include <phosphor-logging/lg2.hpp>

#include <cstdlib>
#include <iostream>
#include <memory>

#include <string>
#include <vector>

struct Options
{
    std::string index;
    std::string package;
    std::string channel;
    std::string oemPayload;
    std::string type;
    std::string data;
    std::string pmask;
    std::string cmask;
    bool info = false;
    bool set = false;
    bool clear = false;
    bool help = false;
};

static void addOptions(CLI::App& app, Options& options)
{
    app.set_help_flag("");
    app.add_flag("-h,--help", options.help, "Print help and exit");
    app.add_option("-x,--index", options.index, "Network interface index");
    app.add_option("-p,--package", options.package, "Package ID");
    app.add_option("-c,--channel", options.channel, "Channel ID");
    app.add_flag("-i,--info", options.info, "Retrieve topology information");
    app.add_flag("-s,--set", options.set, "Set preferred package/channel");
    app.add_flag("-r,--clear", options.clear, "Clear interface settings");
    app.add_option("-o,--oem-payload", options.oemPayload, "OEM payload (hex string)");
    app.add_option("-t,--type", options.type, "Raw command type (hex)");
    app.add_option("-d,--data", options.data, "Raw command payload (hex string)");
    app.add_option("-j,--pmask", options.pmask, "Package enable/disable bitmask");
    app.add_option("-k,--cmask", options.cmask, "Channel enable/disable bitmask");
}

static void usage(char** argv)
{
    CLI::App app;
    Options options;
    app.name(argv[0]);
    addOptions(app, options);
    std::cerr << app.help();
}

static void exitWithError(const char* err, char** argv)
{
    usage(argv);
    lg2::error("ERROR: {ERROR}", "ERROR", err);
    exit(EXIT_FAILURE);
}
/* Reason for False Positive - Any potential exceptions are handled internally
 */
/* coverity[Uncaught exception : FALSE] */
int main(int argc, char** argv)
{
    using namespace phosphor::network;
    using namespace phosphor::network::ncsi;
    CLI::App app{"ncsi-netlink"};
    app.allow_windows_style_options(false);
    Options options;
    addOptions(app, options);
    try
    {
        app.parse(argc, argv);
    }
    catch (const CLI::ParseError& error)
    {
        usage(argv);
        app.exit(error);
        return -1;
    }
    if (options.help)
    {
        usage(argv);
        return -1;
    }
    int packageInt{};
    int channelInt{};
    int indexInt{};

    // Parse out interface argument.
    auto ifIndex = options.index;
    try
    {
        indexInt = stoi(ifIndex, nullptr);
    }
    catch (const std::exception& e)
    {
        exitWithError("Interface not specified.", argv);
    }

    if (indexInt < 0)
    {
        exitWithError("Interface value should be greater than equal to 0",
                      argv);
    }

    // Parse out package argument.
    auto package = options.package;
    try
    {
        packageInt = stoi(package, nullptr);
    }
    catch (const std::exception& e)
    {
        packageInt = DEFAULT_VALUE;
    }

    if (packageInt < 0)
    {
        packageInt = DEFAULT_VALUE;
    }

    // Parse out channel argument.
    auto channel = options.channel;
    try
    {
        channelInt = stoi(channel, nullptr);
    }
    catch (const std::exception& e)
    {
        channelInt = DEFAULT_VALUE;
    }

    if (channelInt < 0)
    {
        channelInt = DEFAULT_VALUE;
    }

    auto payloadStr = options.oemPayload;
    auto cmdStr = options.type;
    auto ssStr = options.data;
    if (!payloadStr.empty())
    {
        std::string byte(2, '\0');
        std::vector<unsigned char> payload;

        if (payloadStr.size() % 2)
            exitWithError("Payload invalid: specify two hex digits per byte.",
                          argv);

        // Parse the payload string (e.g. "000001572100") to byte data
        for (unsigned int i = 1; i < payloadStr.size(); i += 2)
        {
            byte[0] = payloadStr[i - 1];
            byte[1] = payloadStr[i];

            try
            {
                payload.push_back(stoi(byte, nullptr, 16));
            }
            catch (const std::exception& e)
            {
                exitWithError("Payload invalid.", argv);
            }
        }

        if (payload.empty())
        {
            exitWithError("No payload specified.", argv);
        }

        if (packageInt == DEFAULT_VALUE)
        {
            exitWithError("Package not specified.", argv);
        }

        return ncsi::sendOemCommand(
            indexInt, packageInt, channelInt,
            std::span<const unsigned char>(payload.begin(), payload.end()));
    }
    else if (!cmdStr.empty())
    {
        auto dataStr = options.data;
        if (dataStr.empty())
        {
            exitWithError("Payload invalid: specify two hex digits per byte.",
                          argv);
        }
        std::string byte(2, '\0');
        std::vector<unsigned char> data;

        if (dataStr.size() % 2)
            exitWithError("Payload invalid: specify two hex digits per byte.",
                          argv);

        for (unsigned int i = 1; i < dataStr.size(); i += 2)
        {
            byte[0] = dataStr[i - 1];
            byte[1] = dataStr[i];

            try
            {
                data.push_back(stoi(byte, nullptr, 16));
            }
            catch (const std::exception& e)
            {
                exitWithError("Payload invalid.", argv);
            }
        }

        if (data.empty())
        {
            exitWithError("No payload specified.", argv);
        }

        if (packageInt == DEFAULT_VALUE)
        {
            exitWithError("Package not specified.", argv);
        }
        return ncsi::sendCommand(
            indexInt, packageInt, channelInt,
            (int)strtol(cmdStr.c_str(), NULL, 16),
            std::span<const unsigned char>(data.begin(), data.end()));
    }
    else if (options.set)
    {
        // Can not perform set operation without package.
        if (packageInt == DEFAULT_VALUE)
        {
            exitWithError("Package not specified.", argv);
        }
        return ncsi::setChannel(indexInt, packageInt, channelInt);
    }
    else if (options.info)
    {
        return ncsi::getInfo(indexInt, packageInt);
    }
    else if (options.clear)
    {
        return ncsi::clearInterface(indexInt);
    }
    else if (!options.pmask.empty())
    {
        unsigned int mask{};
        try
        {
            size_t lastChar{};
            mask = std::stoul(options.pmask, &lastChar, 0);
            if (lastChar < options.pmask.size())
            {
                exitWithError("Package mask value is not valid", argv);
            }
        }
        catch (const std::exception& error)
        {
            exitWithError("Package mask value is not valid", argv);
        }
        return NetlinkInterface(indexInt).setPackageMask(mask);
    }
    else if (!options.cmask.empty())
    {
        if (packageInt == DEFAULT_VALUE)
        {
            exitWithError("Package is not specified", argv);
        }
        unsigned int mask{};
        try
        {
            size_t lastChar{};
            mask = std::stoul(options.cmask, &lastChar, 0);
            if (lastChar < options.cmask.size())
            {
                exitWithError("Channel mask value is not valid", argv);
            }
        }
        catch (const std::exception& error)
        {
            exitWithError("Channel mask value is not valid", argv);
        }
        return NetlinkInterface(indexInt).setChannelMask(packageInt, mask);
    }
    else
    {
        exitWithError("No Command specified", argv);
    }
    return 0;
}
