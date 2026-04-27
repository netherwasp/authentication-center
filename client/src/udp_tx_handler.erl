-module(udp_tx_handler).
-behaviour(gen_statem).

-export([stop/0, start_link/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {socket, ip, rx_port, destination_ip, destination_port, message_rand, lfsr, key, app_id, sequence}).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init(_Args) ->
    io:format("TX_handler started~n"),
    % {ok, TX_handler_socket} = gen_udp:open(0, [{ip, Source_ip}, binary]),
    % io:format("~lp~n", [RX_port]),
    {ok, wait, #record{message_rand = [], lfsr = [], key = <<"WBFi45C1d3">>}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.
% ====================================================================================================
handle_event(cast, {destination_save, Destination_ip, Destination_port}, wait, Tx) ->
    {keep_state, Tx#record{destination_ip = Destination_ip, destination_port = Destination_port}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {ip_update, Source_ip, RX_port}, wait, Tx) ->
    case Tx#record.socket of
        undefined ->
            {ok, TX_handler_socket} = gen_udp:open(0, [{ip, Source_ip}, binary]);
        _Any ->
            gen_udp:close(Tx#record.socket),
            {ok, TX_handler_socket} = gen_udp:open(0, [{ip, Source_ip}, binary])
    end,
    {keep_state, Tx#record{socket = TX_handler_socket, ip = Source_ip, rx_port = RX_port}};

handle_event(cast, {payload_send, Destination_ip, Destination_port, Payload}, payload_sending, Tx) ->
    gen_udp:send(Tx#record.socket, Destination_ip, Destination_port, Payload),
    gen_udp:close(Tx#record.socket),
    {next_state, wait, Tx, {next_event, cast, {ip_update, Tx#record.ip, Tx#record.rx_port}}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {app_authenticate, Sequence, App_id}, wait, Tx) ->
    {next_state, app_authenticating, Tx#record{message_rand = [], lfsr = [], app_id = App_id, sequence = Sequence}, {next_event, cast, message_rand_generate}};    

handle_event(cast, message_rand_generate, app_authenticating, Tx) ->
    Message_rand = lists:map(fun(_) -> <<Rand:128, _/bitstring>> = binary:encode_unsigned(rand:uniform(trunc(math:pow(2, 128))) bxor trunc(math:pow(2, 128) - 1)), Rand end, lists:seq(1,6)),
    Message_rand_binary = lists:map(fun(Rand) -> binary:encode_unsigned(Rand) end, Message_rand),
    io:format("Message_rand ~lp~n", [Message_rand]),
    io:format("Message_rand_binary ~lp~n", [Message_rand_binary]),
    gen_statem:cast({global, app_lfsr}, {lfsr_generate, ?MODULE, raw_message_create, Message_rand}),
    {keep_state, Tx#record{message_rand = Message_rand_binary, lfsr = []}};

handle_event(cast, {raw_message_create, LFSR}, app_authenticating, Tx) ->
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    io:format("LFSR ~lp~n", [LFSR]),
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    RX_port = Tx#record.rx_port,
    Raw_Message = list_to_binary([<<RX_port:16>>, list_to_binary(Tx#record.app_id)]), 
    gen_statem:cast({global, app_key_gen}, {pseudo_key_generate, ?MODULE, aad_create, Tx#record.key, LFSR_key_hash}),
    IDs = [<<0:256>>, <<0:256>>, <<0:256>>],
    {keep_state, [IDs, "00000000", Raw_Message, Tx#record{lfsr = [<<LFSR1/binary, LFSR2/binary>>, <<LFSR3/binary, LFSR4/binary>>]}]};

handle_event(cast, {aad_create, Pseudo_key}, app_authenticating, [IDs, Type, Raw_Message, Tx]) ->
    [LFSR_rand,_] = Tx#record.lfsr,
    LFSR_id_hash = crypto:hash(sha3_256, LFSR_rand),
    Temp_ids = list_to_binary(lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, IDs)),
    Message_rand =    list_to_binary(Tx#record.message_rand),
    Sequence = Tx#record.sequence,
    Sequence_number = <<Sequence:16>>,
    Message_type = list_to_binary(Type),
    Size = bit_size(Raw_Message),
    Message_size = <<Size:64>>,
    Reserved = <<1,1,1,1,1,1,1,1,1,1>>,
    AAD = list_to_binary([Temp_ids, Message_rand, Sequence_number, Message_type, Message_size, Reserved]),
    {keep_state, Tx, {next_event, cast, {aes_256_gcm_encrypt, Raw_Message, AAD, Pseudo_key}}};

handle_event(cast, {aes_256_gcm_encrypt, Raw_Message, AAD, Pseudo_key}, app_authenticating, Tx) ->
    [_, IV] = Tx#record.lfsr,
    {AES_Encrypted_message, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, Raw_Message, AAD, true),
    Payload = list_to_binary([AAD, Tag, AES_Encrypted_message]),
    io:format("Payload: ~lp~n", [Payload]),
    % change sender ip here for rx gateway 1
    {next_state, payload_sending, Tx, {next_event, cast, {payload_send, {140,31,104,139}, 50040, Payload}}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {user_authenticating, Sequence, IDs}, wait, Tx) ->
    {next_state, user_authenticating, Tx#record{message_rand = [], lfsr = [], sequence = Sequence}, {next_event, cast, {message_rand_generate, IDs}}};    

handle_event(cast, {message_rand_generate, IDs}, user_authenticating, Tx) ->
    Message_rand = lists:map(fun(_) -> <<Rand:128, _/bitstring>> = binary:encode_unsigned(rand:uniform(trunc(math:pow(2, 128))) bxor trunc(math:pow(2, 128) - 1)), Rand end, lists:seq(1,6)),
    Message_rand_binary = lists:map(fun(Rand) -> binary:encode_unsigned(Rand) end, Message_rand),
    gen_statem:cast({global, app_lfsr}, {lfsr_generate, ?MODULE, raw_message_create, Message_rand}),
    {keep_state, [IDs, Tx#record{message_rand = Message_rand_binary, lfsr = []}]};

handle_event(cast, {raw_message_create, LFSR}, user_authenticating, [IDs, Tx]) ->
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    RX_port = Tx#record.rx_port,
    Raw_Message = list_to_binary([<<RX_port:16>>, list_to_binary(IDs)]), 
    io:format("Raw message: ~lp~n", [Raw_Message]),
    gen_statem:cast({global, app_key_gen}, {pseudo_key_generate, ?MODULE, aad_create, Tx#record.key, LFSR_key_hash}),
    {keep_state, [IDs, "FFFFFFFF", Raw_Message, Tx#record{lfsr = [<<LFSR1/binary, LFSR2/binary>>, <<LFSR3/binary, LFSR4/binary>>]}]};

handle_event(cast, {aad_create, Pseudo_key}, user_authenticating, [IDs, Type, Raw_Message, Tx]) ->
    [LFSR_rand,_] = Tx#record.lfsr,
    LFSR_id_hash = crypto:hash(sha3_256, LFSR_rand),
    Temp_ids = list_to_binary(lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, IDs)),
    Message_rand =    list_to_binary(Tx#record.message_rand),
    Sequence = Tx#record.sequence,
    Sequence_number = <<Sequence:16>>,
    Message_type = list_to_binary(Type),
    Size = bit_size(Raw_Message),
    Message_size = <<Size:64>>,
    Reserved = <<1,1,1,1,1,1,1,1,1,1>>,
    AAD = list_to_binary([Temp_ids, Message_rand, Sequence_number, Message_type, Message_size, Reserved]),
    {keep_state, Tx, {next_event, cast, {aes_256_gcm_encrypt, Raw_Message, AAD, Pseudo_key}}};

handle_event(cast, {aes_256_gcm_encrypt, Raw_Message, AAD, Pseudo_key}, user_authenticating, Tx) ->
    [_, IV] = Tx#record.lfsr,
    {AES_Encrypted_message, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, Raw_Message, AAD, true),
    Payload = list_to_binary([AAD, Tag, AES_Encrypted_message]),
    io:format("Payload: ~lp~n", [Payload]),
    {next_state, payload_sending, Tx, {next_event, cast, {payload_send, Tx#record.destination_ip, Tx#record.destination_port, Payload}}};
% ====================================================================================================

handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
