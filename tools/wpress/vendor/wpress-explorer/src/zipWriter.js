function dosDateTime(timestamp) {
  const date = timestamp ? new Date(timestamp * 1000) : new Date();
  const year = Math.max(date.getFullYear(), 1980);
  const month = date.getMonth() + 1;
  const day = date.getDate();
  const hours = date.getHours();
  const minutes = date.getMinutes();
  const seconds = Math.floor(date.getSeconds() / 2);

  return {
    time: (hours << 11) | (minutes << 5) | seconds,
    date: ((year - 1980) << 9) | (month << 5) | day
  };
}

function u16(value) {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16LE(value);
  return buffer;
}

function u32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32LE(value >>> 0);
  return buffer;
}

function write(stream, buffer) {
  return new Promise((resolve, reject) => {
    if (stream.write(buffer)) {
      resolve();
      return;
    }

    stream.once('drain', resolve);
    stream.once('error', reject);
  });
}

function waitForDrain(stream) {
  if (!stream.writableNeedDrain) {
    return Promise.resolve();
  }

  return new Promise((resolve, reject) => {
    stream.once('drain', resolve);
    stream.once('error', reject);
  });
}

export async function writeZipStream(stream, items) {
  const centralDirectory = [];
  let offset = 0;

  for (const item of items) {
    const name = Buffer.from(item.name.replace(/^\/+/, ''), 'utf8');
    const { time, date } = dosDateTime(item.mtime);
    const localHeaderOffset = offset;

    const localHeader = Buffer.concat([
      u32(0x04034b50),
      u16(20),
      u16(0x0800 | 0x0008),
      u16(0),
      u16(time),
      u16(date),
      u32(0),
      u32(0),
      u32(0),
      u16(name.length),
      u16(0),
      name
    ]);

    await write(stream, localHeader);
    offset += localHeader.length;

    let crc32 = 0;
    let size = 0;
    item.writeContent((chunk, nextCrc32) => {
      stream.write(chunk);
      crc32 = nextCrc32;
      size += chunk.length;
      offset += chunk.length;
    });
    await waitForDrain(stream);

    const dataDescriptor = Buffer.concat([
      u32(0x08074b50),
      u32(crc32),
      u32(size),
      u32(size)
    ]);

    await write(stream, dataDescriptor);
    offset += dataDescriptor.length;

    centralDirectory.push({
      name,
      time,
      date,
      crc32,
      size,
      offset: localHeaderOffset
    });
  }

  const centralStart = offset;

  for (const entry of centralDirectory) {
    const header = Buffer.concat([
      u32(0x02014b50),
      u16(20),
      u16(20),
      u16(0x0800 | 0x0008),
      u16(0),
      u16(entry.time),
      u16(entry.date),
      u32(entry.crc32),
      u32(entry.size),
      u32(entry.size),
      u16(entry.name.length),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      u32(0),
      u32(entry.offset),
      entry.name
    ]);

    await write(stream, header);
    offset += header.length;
  }

  const centralSize = offset - centralStart;
  const end = Buffer.concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    u16(centralDirectory.length),
    u16(centralDirectory.length),
    u32(centralSize),
    u32(centralStart),
    u16(0)
  ]);

  await write(stream, end);
}
