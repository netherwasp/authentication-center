-module(app_auth_center_handler).
-behaviour(gen_statem).

-export([stop/0, start/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {port, key, app_ids, user_id, session_keys, ids, sender_ip}).

stop() ->
    gen_statem:stop(?MODULE).

start() ->
    % {ok, IpList} = inet:getifaddrs(),
    % {_, Lan}= lists:keyfind("enp2s0", 1, IpList),
    % {addr, Source_ip} = lists:keyfind(addr, 1, Lan),
    % [Ip_address1, Ip_address2] = [{192,168,1,152}, {192,168,1,152}],
    % RX2_ip = TX_ip
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init(_Args) ->
    Key = <<"WBFi45C1d3">>,
    App_ids = ["OS123_V000_121235123", "OB123_V001_113612100", "AS122_V001_122235613", "BS123_V002_887213212"],
    {ok, server_start, #record{key = Key, app_ids = App_ids}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

% ====================================================================================================
handle_event(cast, {rx2_port_save, RX2_port}, server_start, Server) ->
    % io:format("port saved: ~lp~n", [RX2_port]),
    % io:format("TX_GW started~n"),
    {keep_state, Server#record{port = RX2_port}};

% handle_event(cast, {sender_ip_save, Sender_ip}, server_start, Server) ->
%     {keep_state, Server#record{sender_ip = Sender_ip}};

handle_event(cast, ip_request, server_start, _Server) ->
    % io:format("ip_requested~n"),
    {ok, Addrs} = inet:getifaddrs(),
    Source_ip = hd([Addr || {_, Opts} <- Addrs, {addr, Addr} <- Opts,size(Addr) == 4, Addr =/= {127,0,0,1}]),
    gen_statem:cast({global, udp_rx_gateway2}, {ip_update, Source_ip}),
    keep_state_and_data;

handle_event(state_timeout, [_Old_state, _EventContent], _Server_state, Server_data) ->
    io:format("timeout ~lp~n", [_Old_state]),
    {next_state, _Old_state, Server_data, {next_event, cast, _EventContent}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {Sender_ip, AAD, Tag, AES_Encrypted_message, Message_rand}, server_start, Server) ->
    {next_state, lfsr_generate, Server, {next_event, cast, {Sender_ip, AAD, Tag, AES_Encrypted_message, Message_rand}}};

handle_event(cast, {Sender_ip, AAD, Tag, AES_Encrypted_message, Message_rand}, lfsr_generate, Server) ->
    gen_statem:cast({global, auth_lfsr}, {lfsr_generate, ?MODULE, lfsr_generated, Message_rand}),
    {next_state, lfsr_generating, [Sender_ip, AAD, Tag, AES_Encrypted_message, Server], [{state_timeout, 500, [lfsr_generate, {AAD, Tag, AES_Encrypted_message, Message_rand}]}]};

handle_event(cast, {lfsr_generated, LFSR}, lfsr_generating, [Sender_ip, AAD, Tag, AES_Encrypted_message, Server]) -> 
    [_LFSR1, _LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    IV = <<LFSR3/binary, LFSR4/binary>>,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    {next_state, pseudo_key_generating, [IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server], {next_event, cast, {pseudo_key_generate, LFSR_key_hash}}};

handle_event(cast, {pseudo_key_generate, LFSR_key_hash}, pseudo_key_generating, [IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server]) ->
    gen_statem:cast({global, auth_key_gen}, {pseudo_key_generate, ?MODULE, aes_256_gcm_decrypt, Server#record.key, LFSR_key_hash}),
    {next_state, aes_256_gcm_decrypting, [IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server], [{state_timeout, 500, [pseudo_key_generating, {pseudo_key_generate, LFSR_key_hash}]}]};

handle_event(cast, {aes_256_gcm_decrypt, Pseudo_key}, aes_256_gcm_decrypting, [IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server]) -> 
    case crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, AES_Encrypted_message, AAD, Tag, false) of
        <<Sender_port:16, App_id/bitstring>>  ->
            io:format("Sender port: ~lp~n", [Sender_port]),
            % gen_statem:cast({global, udp_tx_gateway}, {sender_port_save, Sender_port}),
            {next_state, app_authenticating, [Sender_ip, Sender_port, Server], {next_event, cast, {app_authenticate, App_id}}};
        _Any ->
            {next_state, server_start, Server}
    end;
    
handle_event(cast, {app_authenticate, App_id}, app_authenticating, [Sender_ip, Sender_port, Server]) ->
    io:format("app authenticated? ~p~n", [lists:member(binary_to_list(App_id), Server#record.app_ids)]),
    case lists:member(binary_to_list(App_id), Server#record.app_ids) of
        true ->
            % io:format("auth_token generating~n"),
            % gen_statem:cast({global, udp_tx_gateway}, {sender_ip_save, Server#record.sender_ip}),
            {next_state, auth_token_creating, Server, {next_event, cast, {auth_token_create, App_id, Sender_ip, Sender_port}}};
        false ->
            gen_statem:cast({global, udp_tx_gateway}, {payload_send, Sender_ip, Sender_port, <<"transaction_error">>}),
            {next_state, server_start, Server}
    end;

handle_event(cast, {auth_token_create, App_id, Sender_ip, Sender_port}, auth_token_creating, Server) ->
    Now = calendar:datetime_to_gregorian_seconds(calendar:universal_time()),
    Auth_token = crypto:hash(sha3_256, term_to_binary([App_id, Sender_ip, Sender_port, Now, Now + 3600])),
    ets:insert(auth_token, {Auth_token, {App_id, Sender_ip, Sender_port, Now, Now + 3600}}),
    % io:format("~lp~n", [ets:tab2list(auth_token)]),
    IDs = [Auth_token, <<0:256>>, <<0:256>>],
    gen_statem:cast({global, udp_tx_gateway}, {message_rand_generate, Server#record.port, Sender_ip, Sender_port, Auth_token, IDs}), 
    {next_state, server_start, Server};
% ====================================================================================================

handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
